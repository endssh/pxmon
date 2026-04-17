package cluster

import (
	"errors"
	"sort"
	"strings"
)

func (s *Service) AddClusterTags(selector string, tags []string) (Cluster, error) {
	return s.updateClusterTags(selector, tags, true)
}

func (s *Service) RemoveClusterTags(selector string, tags []string) (Cluster, error) {
	return s.updateClusterTags(selector, tags, false)
}

func (s *Service) updateClusterTags(selector string, tags []string, add bool) (Cluster, error) {
	reg, err := s.store.Load()
	if err != nil {
		return Cluster{}, err
	}
	c, idx, err := findCluster(reg, selector)
	if err != nil {
		return Cluster{}, err
	}
	changes := make(map[string]struct{}, len(tags))
	for _, t := range normalizeTagList(tags) {
		changes[t] = struct{}{}
	}
	if len(changes) == 0 {
		return c, errors.New("at least one non-empty tag is required")
	}

	current := make(map[string]struct{}, len(c.Tags))
	for _, t := range normalizeTagList(c.Tags) {
		current[t] = struct{}{}
	}
	if add {
		for t := range changes {
			current[t] = struct{}{}
		}
	} else {
		for t := range changes {
			delete(current, t)
		}
	}
	out := make([]string, 0, len(current))
	for t := range current {
		out = append(out, t)
	}
	sort.Strings(out)
	c.Tags = out
	c.UpdatedAt = s.now().UTC()
	reg.Clusters[idx] = c
	if err := s.store.Save(reg); err != nil {
		return Cluster{}, err
	}
	_ = s.AppendChange("cluster.tags", c.Name, strings.Join(out, ","))
	return c, nil
}

func (s *Service) ListClusterTags(selector string) ([]string, error) {
	c, err := s.Get(selector)
	if err != nil {
		return nil, err
	}
	return normalizeTagList(c.Tags), nil
}

func (s *Service) AddKVMTag(selector, vm string, tags []string) (Cluster, error) {
	return s.updateKVMTags(selector, vm, tags, true)
}

func (s *Service) RemoveKVMTag(selector, vm string, tags []string) (Cluster, error) {
	return s.updateKVMTags(selector, vm, tags, false)
}

func (s *Service) updateKVMTags(selector, vm string, tags []string, add bool) (Cluster, error) {
	vm = strings.TrimSpace(vm)
	if vm == "" {
		return Cluster{}, errors.New("vm name is required")
	}
	reg, err := s.store.Load()
	if err != nil {
		return Cluster{}, err
	}
	c, idx, err := findCluster(reg, selector)
	if err != nil {
		return Cluster{}, err
	}
	if c.KVMTags == nil {
		c.KVMTags = map[string][]string{}
	}
	current := make(map[string]struct{}, len(c.KVMTags[vm]))
	for _, t := range normalizeTagList(c.KVMTags[vm]) {
		current[t] = struct{}{}
	}
	changes := normalizeTagList(tags)
	if len(changes) == 0 {
		return Cluster{}, errors.New("at least one non-empty tag is required")
	}
	if add {
		for _, t := range changes {
			current[t] = struct{}{}
		}
	} else {
		for _, t := range changes {
			delete(current, t)
		}
	}
	out := make([]string, 0, len(current))
	for t := range current {
		out = append(out, t)
	}
	sort.Strings(out)
	if len(out) == 0 {
		delete(c.KVMTags, vm)
	} else {
		c.KVMTags[vm] = out
	}
	c.KVMTags = normalizeVMTagMap(c.KVMTags)
	c.UpdatedAt = s.now().UTC()
	reg.Clusters[idx] = c
	if err := s.store.Save(reg); err != nil {
		return Cluster{}, err
	}
	_ = s.AppendChange("kvm.tags", c.Name, vm+"="+strings.Join(out, ","))
	return c, nil
}

func (s *Service) ListKVMTags(selector, vm string) (map[string][]string, error) {
	c, err := s.Get(selector)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(c.KVMTags))
	for k, v := range c.KVMTags {
		if vm != "" && !strings.EqualFold(strings.TrimSpace(vm), k) {
			continue
		}
		out[k] = append([]string(nil), normalizeTagList(v)...)
	}
	return out, nil
}
