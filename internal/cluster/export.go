package cluster

import (
	"crypto/aes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

const (
	exportMagic   = "OBSCTLEXP1:"
	exportVersion = 1
	saltBytes     = 16
	scryptN       = 1 << 15
	scryptR       = 8
	scryptP       = 1
)

// ExportBundle is the portable payload produced by Service.Export. It is
// self-contained: it includes every cluster (with stored credentials),
// telegram bot settings, locker config, and alert policies.
type ExportBundle struct {
	Version    int      `json:"version"`
	ExportedAt string   `json:"exported_at"`
	Registry   Registry `json:"registry"`
}

// ImportMode controls how an imported bundle is merged into the current store.
type ImportMode string

const (
	// ImportModeMerge adds clusters from the bundle; existing clusters with
	// the same name are replaced with the imported copy.
	ImportModeMerge ImportMode = "merge"
	// ImportModeReplace wipes the current registry and replaces it with the
	// imported bundle as-is.
	ImportModeReplace ImportMode = "replace"
)

// ImportReport summarizes what happened during an import.
type ImportReport struct {
	Added           int
	Replaced        int
	TotalAfter      int
	TelegramApplied bool
	LockerApplied   bool
	Mode            ImportMode
}

// Export writes an encrypted, passphrase-protected bundle of the full
// registry to outPath. The bundle can be imported on another machine with
// the same password — no master key transfer required.
func (s *Service) Export(outPath, password string) error {
	if strings.TrimSpace(outPath) == "" {
		return errors.New("export: output path is required")
	}
	if strings.TrimSpace(password) == "" {
		return errors.New("export: password is required")
	}

	reg, err := s.store.Load()
	if err != nil {
		return fmt.Errorf("export: load registry: %w", err)
	}

	bundle := ExportBundle{
		Version:    exportVersion,
		ExportedAt: s.now().UTC().Format(time.RFC3339),
		Registry:   reg,
	}

	payload, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return fmt.Errorf("export: encode bundle: %w", err)
	}

	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("export: generate salt: %w", err)
	}

	key, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, masterKeyBytes)
	if err != nil {
		return fmt.Errorf("export: derive key: %w", err)
	}

	ciphertext, err := encrypt(payload, key)
	if err != nil {
		return fmt.Errorf("export: encrypt: %w", err)
	}

	blob := append([]byte{}, salt...)
	blob = append(blob, ciphertext...)
	encoded := exportMagic + base64.StdEncoding.EncodeToString(blob) + "\n"

	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("export: create output dir: %w", err)
		}
	}

	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(encoded), 0o600); err != nil {
		return fmt.Errorf("export: write temp: %w", err)
	}
	if err := os.Rename(tmp, outPath); err != nil {
		return fmt.Errorf("export: replace output: %w", err)
	}
	return nil
}

// Import reads an exported bundle from inPath using password, and applies
// it to the local registry according to mode.
func (s *Service) Import(inPath, password string, mode ImportMode) (ImportReport, error) {
	if strings.TrimSpace(inPath) == "" {
		return ImportReport{}, errors.New("import: input path is required")
	}
	if strings.TrimSpace(password) == "" {
		return ImportReport{}, errors.New("import: password is required")
	}
	if mode == "" {
		mode = ImportModeMerge
	}
	if mode != ImportModeMerge && mode != ImportModeReplace {
		return ImportReport{}, fmt.Errorf("import: unsupported mode %q", mode)
	}

	raw, err := os.ReadFile(inPath)
	if err != nil {
		return ImportReport{}, fmt.Errorf("import: read input: %w", err)
	}
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, exportMagic) {
		return ImportReport{}, errors.New("import: not a PXmon export bundle")
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, exportMagic))
	if err != nil {
		return ImportReport{}, fmt.Errorf("import: decode payload: %w", err)
	}
	if len(blob) < saltBytes+aes.BlockSize {
		return ImportReport{}, errors.New("import: payload truncated")
	}
	salt := blob[:saltBytes]
	ciphertext := blob[saltBytes:]

	key, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, masterKeyBytes)
	if err != nil {
		return ImportReport{}, fmt.Errorf("import: derive key: %w", err)
	}

	plaintext, err := decrypt(ciphertext, key)
	if err != nil {
		return ImportReport{}, errors.New("import: wrong password or corrupt bundle")
	}

	var bundle ExportBundle
	if err := json.Unmarshal(plaintext, &bundle); err != nil {
		return ImportReport{}, fmt.Errorf("import: parse bundle: %w", err)
	}
	if bundle.Version == 0 || bundle.Version > exportVersion {
		return ImportReport{}, fmt.Errorf("import: unsupported bundle version %d", bundle.Version)
	}

	incoming := bundle.Registry
	if incoming.Clusters == nil {
		incoming.Clusters = []Cluster{}
	}

	report := ImportReport{Mode: mode}

	if mode == ImportModeReplace {
		report.Added = len(incoming.Clusters)
		report.TotalAfter = len(incoming.Clusters)
		report.TelegramApplied = incoming.Telegram.Token != "" || incoming.Telegram.Enabled || len(incoming.Telegram.AllowedUserIDs) > 0
		report.LockerApplied = incoming.Locker.PasswordHash != "" || incoming.Locker.Enabled
		if err := s.store.Save(incoming); err != nil {
			return ImportReport{}, fmt.Errorf("import: save: %w", err)
		}
		return report, nil
	}

	current, err := s.store.Load()
	if err != nil {
		return ImportReport{}, fmt.Errorf("import: load current: %w", err)
	}
	if current.Clusters == nil {
		current.Clusters = []Cluster{}
	}

	existingByName := make(map[string]int, len(current.Clusters))
	for i, c := range current.Clusters {
		existingByName[strings.ToLower(c.Name)] = i
	}

	for _, inc := range incoming.Clusters {
		key := strings.ToLower(strings.TrimSpace(inc.Name))
		if key == "" {
			continue
		}
		inc.Alerts = ensureAlertPolicy(inc.Alerts)
		if idx, ok := existingByName[key]; ok {
			// Preserve original ID to keep references stable.
			inc.ID = current.Clusters[idx].ID
			current.Clusters[idx] = inc
			report.Replaced++
		} else {
			if strings.TrimSpace(inc.ID) == "" {
				inc.ID = newClusterID()
			}
			current.Clusters = append(current.Clusters, inc)
			existingByName[key] = len(current.Clusters) - 1
			report.Added++
		}
	}

	if incoming.Telegram.Token != "" || incoming.Telegram.Enabled || len(incoming.Telegram.AllowedUserIDs) > 0 {
		current.Telegram = incoming.Telegram
		report.TelegramApplied = true
	}
	if incoming.Locker.PasswordHash != "" || incoming.Locker.Enabled {
		current.Locker = incoming.Locker
		report.LockerApplied = true
	}
	if strings.TrimSpace(current.ActiveClusterID) == "" {
		current.ActiveClusterID = incoming.ActiveClusterID
	}

	report.TotalAfter = len(current.Clusters)
	if err := s.store.Save(current); err != nil {
		return ImportReport{}, fmt.Errorf("import: save: %w", err)
	}
	return report, nil
}
