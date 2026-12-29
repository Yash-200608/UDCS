# Running research code on UDCS: the `udcs` client

> **Current status:** running your own code is **turned off** on every UDCS deployment until the lab-image security review and the administrator node-eligibility controls are complete ([ADR 0001](../decisions/0001-workload-isolation.md), [ADR 0002](../decisions/0002-user-code-packaging.md)).
>
> **What works today:**
> - You can prepare a project, validate it against the deployment, and upload and register it. Registering means the controller checks it as well.
> - The built-in catalog jobs run normally.
>
> `udcs submit` tells you plainly when no job was created.

## 1. Log in

```
udcs login --server https://udcs.your-university.edu
```

**How the password and session are handled:**
- The password is read from a hidden prompt only, never from a flag or an environment variable.
- The session token is bound to that server and expires after the deployment's session lifetime (12 h by default).
- **Windows:** it is stored encrypted with DPAPI for your Windows account (`%APPDATA%\udcs\session`).
- **Elsewhere:** it is stored in a file only you can read (`~/.config/udcs/session`).

**Campus CA.** If your campus uses its own certificate authority, add `--ca-bundle campus-ca.pem` once; it is remembered.

**Other commands:** `udcs whoami` shows who you are logged in as; `udcs logout` revokes the session.

## 2. Create or select a project

```
udcs init my-analysis          # writes my-analysis/udcs.toml and my-analysis/main.py
cd my-analysis
```

**Selecting a project:** every command acts on the nearest `udcs.toml` (searching upward from the current directory), or on `-C DIR`.

**An example `udcs.toml`:**

```toml
[project]
name = "protein-fold"
version = "0.3.1"
python = "3.12"            # must equal the environment's Python
resource_class = "cpu"     # cpu | memory | disk | gpu

[entry]
script = "src/main.py"
args = ["--epochs", "10"]

[environment]              # written by `udcs env use`
digest = "<64 hex characters>"
requirements = ["numpy==2.1.3", "scipy==1.14.1"]

[[datasets]]               # written by `udcs dataset add`
name = "train"             # read-only at inputs/train/
digest = "<64 hex characters>"

[files]
include = ["src/**/*.py", "configs/*.yaml"]   # what is packaged (an allowlist)
allow_flagged = []

[limits]                   # can only lower the deployment's limits
max_runtime_seconds = 3600
max_output_bytes = 268435456
max_output_files = 1000

[config]                   # given to your code as config.json
seed = 42
```

**What your code sees when it runs:**
- the working directory holds `src/`, `inputs/<name>/`, `config.json` and `out/`;
- **write results only under `out/`**;
- there is **no network access**.

## 3. Dependencies: approved environments only

Nothing is ever installed on lab PCs. No pip, no `setup.py`, no internet. Instead, administrators build and approve **environments**: prebuilt, wheel-only Python installations with a fixed lock of package versions.

```
udcs env list                  # approved environments
udcs env show sci-py312        # its Python version, platform and every package it provides
udcs env use sci-py312         # writes the digest and Python version into udcs.toml
```

Then declare what you import as exact pins (`"numpy==2.1.3"`); ranges are refused. `udcs check` tells you if a pin is missing and which version the environment provides instead.

**Need a package that no environment has?** Ask your administrator. A new environment is a reviewed change, not something the client can do.

**Administrators: publishing an environment.** Install the wheels into a clean virtual environment on a build machine, then upload its `site-packages`:

```
udcs env push <venv>\Lib\site-packages --name torch-py312 --python 3.12 --platform win_amd64
```

Exact pins come from each `*.dist-info/METADATA` (a local label such as `+cu126` is dropped from the pin). `__pycache__`, `*.pyc` and `*.pth` files are left out, and links are refused. The command prints the digest; review it and approve it with `POST /admin/packages/{digest}/approve`. Limits come from the package policy: `max_environment_files` (50,000), `max_environment_bytes` (8 GiB) and `max_file_bytes` (256 MiB per file). Environment files may be up to `max_environment_file_bytes` (2 GiB), because CUDA libraries exceed 1 GiB; only an administrator can upload a file above `max_file_bytes`, so an administrator publishes such an environment. All are set through `UDCS_PACKAGE_POLICY`.

## 4. Data

**Attaching an existing dataset.** Datasets are uploaded separately from code, and an administrator approves them before any package can use them:

```
udcs dataset list
udcs dataset add train measurements==2026-10      # mount name, then the dataset
```

**Uploading your own data:**

```
udcs dataset push ./measurements --name measurements --version 2026-10
```

It prints a digest. Give that to your administrator for approval. Until it is approved, `udcs dataset add` cannot find it.

## 5. Check before uploading

```
udcs check            # or: udcs check --offline (no server checks)
```

**What `check` verifies:**
- the spec;
- which files are packaged, and which were excluded and why;
- safe file names (no reserved names, links, junctions or case collisions);
- the deployment's size limits;
- the environment (approved, the same Python, every pin present);
- the datasets (approved);
- whether running user code is enabled.

It never uploads anything.

**Never packaged, whatever `include` says:**
- version control (`.git` and similar);
- caches (`__pycache__`, `.pytest_cache`, …) and virtual environments;
- old results (`udcs-results/`);
- well-known secret files: `.env*`, `*.pem`, `*.key`, `id_rsa*`, `credentials*.json`, `.ssh/`, `.aws/` and similar.

Naming one of these explicitly is an error, not a silent drop.

**Secret heuristic.** `check` also looks for likely secrets inside selected files: private keys, cloud and GitHub tokens, `password = "..."`.
- This is a **heuristic, not a guarantee**; the `include` allowlist is the real control.
- For a false positive, list the exact path under `files.allow_flagged`.

## 6. Submit and monitor

```
udcs submit                    # check, upload, register, then submit
udcs jobs                      # your jobs
udcs status JOB
udcs watch JOB                 # follow progress and logs; Ctrl-C detaches, it does not cancel
udcs logs JOB [--follow]
udcs cancel JOB
```

**Uploads:**
- They are chunked and resumable.
- Files you already uploaded are not sent again. They are checked 500 at a time, so this takes seconds.
- Many small files are slow, about 13 per second, so put large or numerous data files in a dataset.

**While user code is disabled:** `submit` uploads and registers the package and then stops, with exit code 3. When your administrator enables it, run `udcs submit` again; nothing is re-uploaded.

**Trying the pipeline today:** catalog jobs work now:

```
udcs submit --catalog cpu --units 100000
```

## 7. Fetch verified results

```
udcs fetch JOB                 # into udcs-results/<job>/
udcs fetch JOB -o results/ --resume
```

**Every output file is checked before it is kept:**
- it is downloaded to a temporary file;
- its SHA-256 is checked;
- it is placed **without ever overwriting** an existing file.

**Refused outright:** paths that would escape the target directory, junctions planted in it, and outputs from a different attempt than the job's.

**`udcs-receipt.json`** records the job, the attempt, the package and every file's hash.

**What "verified" means.** The files are exactly what the lab PC reported. This proves the download is intact. It does **not** prove that the lab PC computed them correctly (threat T26).

For catalog jobs, `fetch` recomputes the expected checksum locally rather than trusting the server's verdict.

## Using the portal instead: write code in the browser

The researcher portal can do all of the above for a project that is one Python file.

1. **Projects > Write code** (`/projects/write`). Name the project, write the code (a PyTorch example is filled in), and choose GPU or CPU, an approved environment, optionally an approved dataset, and the job memory (blank means 4,096 MB for GPU and 256 MB for CPU). The example needs an environment that contains PyTorch.
2. **Create and check.** The portal writes `main.py` and `udcs.toml` on its server and runs the same checks as `udcs check`. It never runs your code.
3. **Save, check and submit.** This registers the project and creates the job. While user code is disabled, the page says so and no job is created.
4. **The job page** shows the log and, once the job succeeds, its output files. **Edit this job's code** opens the code that job ran as a new project, so you can fix it and submit again.

**Limits:**
- The code can be at most 256 KiB. For several files, other `udcs.toml` settings or a different runtime limit (the default is 1 hour), use **Open a project folder** or the client.
- GPU or CPU is chosen when the project is created and cannot be changed afterwards.
- A session holds one project at a time. It is deleted when you sign out, when your session ends from inactivity (30 minutes by default), or an hour after the last save. Text you have not saved is not kept, so keep your own copy.

## When execution is enabled

These are the rules once an administrator enables user code ([ADR 0003](../decisions/0003-package-execution.md)).

**Where it runs.** Your package goes only to a lab PC an administrator marked eligible, which has proven it can run sandboxed code and runs your Python version. If you use an environment, the PC must also match its platform.

**How it runs.** Your entry script runs as `__main__`. Its imports come from your source tree and your environment only. There is no network.

**Exit code.** Exit code 0 with outputs is success. Any other exit code is recorded, and the job is **not** retried, since it would fail the same way again. A node problem is retried on another PC.

**Logs.** stdout and stderr are saved under `udcs-logs/` in your results (last 4 MiB of each). The last lines also appear in `udcs logs`. `out/udcs-logs/` is reserved.

**Checkpoints.** To survive a move to another PC, write your own state to `state/checkpoint.bin` (at most 1 MiB). It is restored before your code starts again. A restarted run otherwise begins from scratch, with `out/` empty.

**Limits.** Your runtime (paused time does not count), disk use and outputs are limited by your `[limits]` and the deployment's policy.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Usage: nothing to do, not confirmed, not found |
| 2 | The project or spec is invalid |
| 3 | Running user code is disabled on this deployment |
| 4 | Server, network or authentication problem |
| 5 | A hash, size or path check failed |
| 6 | `watch`: the job ended failed or cancelled |
