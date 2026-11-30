# Deploying Underload

One container runs everything: the backend, the built frontend it serves, and
the deliberately vulnerable demo target (inside the container only, at
`http://127.0.0.1:9000`).

## What protects a hosted copy

- **Access key.** With `ACCESS_KEY` set, every API call needs it and the page
  asks for it before it shows the app. The container refuses to start without
  one. Wrong keys are slowed down and locked out after 20 attempts in 5 minutes.
- **Consent gate.** Unchanged: a scan or load test still needs the
  authorization confirmation, checked on the server.
- **Limits.** One scan at a time by default on Render (`render.yaml`), plus the
  scan watchdog and load caps described in `LOAD_EVIDENCE_UPDATE.md`.
- **Optional target allowlist.** `ALLOWED_TARGET_HOSTS=127.0.0.1,localhost`
  makes the hosted copy accept only the bundled demo target.

The access key is one shared password, not user accounts. Give it only to
people you would let run a load test from your server.

## 1. Push the code to GitHub

The repository is already linked to `github.com/KLUROSHAN/capstoneproject`.
This folder also holds reports, slides and backups that should not be
published, so add only the application files:

```bash
cd ~/Desktop/capstoneproject
git add backend frontend deploy Dockerfile .dockerignore render.yaml \
        run_local.sh DEPLOY.md LOAD_EVIDENCE_UPDATE.md
git status            # check the list: no reports, no PDFs, no _backup folder
git commit -m "Direct load evidence, access key, single-container deployment"
git push origin main
```

If your branch is not called `main`, use the name `git branch` shows.

## 2. Create the service on Render

1. Sign in at render.com with your GitHub account.
2. New, then Blueprint, and pick the `capstoneproject` repository. Render reads
   `render.yaml`.
3. When asked for `ACCESS_KEY`, type a password of your choice. This is the key
   the page will ask visitors for.
4. Apply. The first build takes several minutes. The public link appears at
   the top of the service page when it is live.

Without the Blueprint: New, then Web Service, pick the repository, runtime
Docker, plan Free, health check path `/api/health`, and add the `ACCESS_KEY`
environment variable by hand.

## 3. Use the hosted copy

Open the link, enter the access key, then on the Security scan tab:

- Target `http://127.0.0.1:9000`
- Tick the consent box, enable load, concurrency `24`, load path `/__slow?ms=250`
- Optional: low-privilege token `customer-token`, log endpoint `/__truth`

`127.0.0.1` here means the container itself, where the demo target runs. It
does not mean your own computer; a hosted copy cannot reach that.

## Things to know about the free plan

- The service sleeps after 15 minutes without visitors and takes up to a
  minute to wake. Open the link shortly before a demo.
- Scan history is kept in memory and is lost when the service sleeps or restarts.
- Render may suspend a free service that sends heavy traffic to the public
  internet. Keep hosted load on the bundled target; to enforce that, uncomment
  `ALLOWED_TARGET_HOSTS` in `render.yaml`.
- A free instance has little CPU, so load numbers there are not comparable
  with runs on your own machine.

## Settings

| Variable | Meaning | Default |
|---|---|---|
| `ACCESS_KEY` | Password required for every API call | none; container will not start without it |
| `ALLOW_OPEN_ACCESS` | `1` lets the container start with no key | `0` |
| `ALLOWED_TARGET_HOSTS` | Comma-separated hosts that may be tested | any |
| `DEMO_TARGET` | `0` turns off the bundled vulnerable target | `1` |
| `ENGINE2_MAX_CONCURRENT_SCANS` | Scans allowed at once | `4` (`1` in `render.yaml`) |
| `PORT` | Port to listen on (set by the host) | `8000` |
| `ALLOWED_ORIGINS` | Extra browser origins, only if the UI is hosted elsewhere | none |

## Try the container on your own machine first (needs Docker)

```bash
cd ~/Desktop/capstoneproject
docker build -t underload .
docker run --rm -p 8000:8000 -e ACCESS_KEY=choose-a-password underload
# open http://localhost:8000
```

## What was and was not tested

Tested: the access key, the target allowlist and frontend serving
(`backend/tests/test_deploy.py`); the start script and folder layout the
image uses; a full scan and PDF report through the single service; the access
prompt in a real browser.

Not tested: the Docker image build itself (no Docker daemon was available
where this was prepared) and the Render deployment. If the build fails on
Render, the build log will show which step.
