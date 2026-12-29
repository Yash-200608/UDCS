# CIFAR-10 GPU training

Train a small convolutional image classifier on one GPU. Each epoch logs training loss and held-out test accuracy. The job writes `out/metrics.json` and `out/model.pt`, including the class order. This example does not support checkpoint recovery.

## Prepare on a trusted build machine

Use a compatible Python 3.12 PyTorch/CUDA and torchvision environment. Download CIFAR-10 outside the sandbox using torchvision:

```powershell
python -c "from torchvision.datasets import CIFAR10; CIFAR10('cifar-data', train=True, download=True)"
```

The directory `cifar-data` must contain `cifar-10-batches-py/` with the extracted batch files and metadata. Review and publish the data and the environment through the normal administrator approval process. Do not download data or install dependencies inside the workload.

## Run locally

From the repository root, using the prepared environment and data:

```powershell
python examples/cifar10_train/src/train.py --data cifar-data --out cifar-results
```

Add `--cpu` for a CPU-only local run. The default requires CUDA. The script reads `config.json` if present, otherwise it uses its defaults.

## Run through UDCS

1. An administrator publishes and approves a compatible environment containing `torch` and `torchvision`, and approves the prepared dataset. A PyTorch environment has files over 256 MiB, so an administrator must upload it. Follow the [researcher guide](../../docs/guides/researcher-client.md) for publishing and eligibility requirements.
2. From this directory, run `udcs env use <approved-environment>` and `udcs dataset add train <approved-dataset>`. Declare the exact versions of `torch` and `torchvision` supplied by the environment in `[environment].requirements` in `udcs.toml`.
3. Run `udcs check`, then `udcs submit --memory-mb 4096` (the 256 MiB default is too small for PyTorch). A GPU job starts only on a PC nobody is using. Follow the returned job ID with `udcs watch <job-id>` and retrieve outputs with `udcs fetch <job-id>`.

Submission requires the deployment's user-code gates and node eligibility to be enabled by the operator after the required security reviews. A connected node alone is insufficient. GPU compatibility and sandbox CUDA support must be verified on the target machine. No multi-GPU execution is configured here.
