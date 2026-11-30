# How we work in this repository

## One-time setup

1. Accept the GitHub invitation to the repository (check your e-mail or github.com/notifications).
2. Clone it:
   ```bash
   git clone https://github.com/siraglez/sim600-container-vuln-prioritisation.git
   cd sim600-container-vuln-prioritisation
   ```
3. Create the Python environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate          # Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and add your own keys. **`.env` is never committed.**

## Branches

| Branch | Owner | Purpose |
| --- | --- | --- |
| `main` | everyone (via pull requests only) | Working, reviewed version |
| `scanning` | Block A | Image list, scanner scripts, findings |
| `prioritisation` | Block B | Enrichment, rankings, KEV recall |
| `analysis` | Block C | Overlap, statistics, figures, results pack |

Never push directly to `main`.

## Daily workflow

```bash
git checkout main && git pull            # get the latest shared work
git checkout <your-branch>
git merge main                           # bring your branch up to date
# ... work ...
git add <files>
git commit -m "B: add EPSS download script"
git push
```

When a piece of work is ready, open a **pull request** from your branch to `main` on GitHub. **Sira (@siraglez) is the code owner and reviews and approves every pull request** (see `CODEOWNERS`); the pull request can be merged once she has approved it. Sira's own pull requests are reviewed by Nishan or Sabin.

**Commit messages:** start with your block letter (`A:`, `B:`, `C:`) and say what changed.

## Rules

1. **Interfaces are fixed in `data/README.md`.** If you need to change a column, discuss it first – the other blocks depend on it.
2. **Raw data is never edited by hand.** Everything in `data/` and `results/` must be produced by a script, so anyone can rerun the pipeline.
3. **Never commit secrets** (API keys, tokens, passwords). Use `.env`. If a secret is committed by mistake, tell the group and rotate it – deleting the file is not enough, it stays in the history.
4. **Write decisions down** in `docs/decisions.md` (what, why, date, who).
5. **Snapshot date** (`config.json`): scans, EPSS and KEV must all be taken on the same day.
6. Shared figures and tables are fine to reuse, but **each person writes their own report text**.
