# Publish to GitHub

## 1) Initialize repository
```bash
git init
git add .
git commit -m "chore: initial open-source release package"
```

## 2) Create remote and push
```bash
git branch -M main
git remote add origin <your-github-repo-url>
git push -u origin main
```

## 3) Create first tag
```bash
git tag v0.1.0
git push origin v0.1.0
```

## 4) Optional repository settings
- Enable branch protection for `main`
- Enable Dependabot alerts
- Add issue labels and project board
- Add release notes for tag `v0.1.0`
