# Access the toolkit from another laptop without exposing it

**Recommended: keep the repo PRIVATE.** A public repository isn't needed. You can authenticate on each trusted laptop or VM. This chat doesn't currently have a connected GitHub account, so it has not created or uploaded a repo.

## Option A: GitHub CLI on both laptops (simple)

On Kali, after extracting the toolkit:

```bash
sudo apt update && sudo apt install -y git gh
cd SANReN_2026_Universal_Interactive_Toolkit
gh auth login
# Choose GitHub.com + HTTPS + login via browser; avoid pasting personal tokens here.
git init
git add .
git status
# REVIEW FILES CAREFULLY to ensure no secrets or challenge artifacts.
git commit -m "Initial SANReN toolkit"
gh repo create sanren-ctf-private-toolkit --private --source=. --remote=origin --push
```

On your **other trusted laptop**:

```bash
sudo apt update && sudo apt install -y git gh python3 unzip
gh auth login
gh repo clone YOUR_GITHUB_USERNAME/sanren-ctf-private-toolkit
cd sanren-ctf-private-toolkit
python3 run.py
```

Replace YOUR_GITHUB_USERNAME with your actual GitHub login. The GitHub CLI creates a *private* repository above, not a public one. If you already have a repo, use `git remote add origin ...` and `git push` after reviewing files rather than creating another repo.

## Option B: Read-only SSH deploy key for a specific private repo

Use a deploy key if the second VM should **download but not push** and you do not want to sign in to your full GitHub account from that VM.

On the VM (generate a DIFFERENT key for each computer):

```bash
ssh-keygen -t ed25519 -f ~/.ssh/sanren_toolkit_readonly -C "sanren-vm-readonly"
cat ~/.ssh/sanren_toolkit_readonly.pub
```

On GitHub (on a trusted browser): your *private repo* > **Settings > Deploy keys > Add deploy key**. Paste the **public `.pub`** contents only. **Leave 'Allow write access' unchecked.** Then add an SSH host alias to the VM's `~/.ssh/config`:

```sshconfig
Host github-sanren
    HostName github.com
    User git
    IdentityFile ~/.ssh/sanren_toolkit_readonly
    IdentitiesOnly yes
```

Clone using the alias:

```bash
git clone git@github-sanren:YOUR_GITHUB_USERNAME/sanren-ctf-private-toolkit.git
```

Check the GitHub host key against GitHub's officially published fingerprints before trusting it the first time. Never share `~/.ssh/sanren_toolkit_readonly` (private key), only the `.pub` public half.

## Option C: Fine-grained personal access token (PAT)

A scoped PAT with **Contents: Read-only** restricted to one repo can clone a private repository. Prefer `gh auth login` or a deploy key instead, because command-line tokens can leak into terminal history and logs. Store access tokens in your OS credential manager, never in code, ZIP archives, shell history, or a chat. Revoke tokens when no longer needed.

## Sharing with teammates

If teammates need access, invite them to the private repository using **Settings > Collaborators and teams** and grant the minimum permissions. Do not use a shared private key or make the repository public just for convenience.

## Safe refresh from the other laptop

```bash
git pull --ff-only
```

Avoid putting flags, credentials or competition-protected challenge files into GitHub even if the repo is private. Review the event's sharing and automation rules.
