"""Train a CIFAR-10 classifier on an offline torchvision dataset."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path


def read_config(path: Path) -> dict:
    config = {"epochs": 5, "batch_size": 128, "learning_rate": 0.001, "seed": 42}
    if path.exists():
        config.update(json.loads(path.read_text(encoding="utf-8")))
    for key in ("epochs", "batch_size"):
        if type(config[key]) is not int or config[key] < 1:
            raise ValueError(f"{key} must be a positive integer")
    if not isinstance(config["learning_rate"], (int, float)) or config["learning_rate"] <= 0:
        raise ValueError("learning_rate must be positive")
    if type(config["seed"]) is not int:
        raise ValueError("seed must be an integer")
    return config


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpu", action="store_true", help="Allow CPU for local testing")
    parser.add_argument("--data", type=Path, default=Path("inputs/train"))
    parser.add_argument("--config", type=Path, default=Path("config.json"))
    parser.add_argument("--out", type=Path, default=Path("out"))
    args = parser.parse_args()

    import torch
    from torch import nn
    from torch.utils.data import DataLoader
    from torchvision import datasets, transforms

    config = read_config(args.config)
    if not args.cpu and not torch.cuda.is_available():
        raise RuntimeError("CUDA is required for this GPU job; use --cpu only for local testing")
    device = torch.device("cpu" if args.cpu else "cuda")
    torch.manual_seed(config["seed"])
    transform = transforms.Compose(
        [
            transforms.ToTensor(),
            transforms.Normalize((0.4914, 0.4822, 0.4465), (0.2470, 0.2435, 0.2616)),
        ]
    )
    train = datasets.CIFAR10(args.data, train=True, download=False, transform=transform)
    test = datasets.CIFAR10(args.data, train=False, download=False, transform=transform)
    train_loader = DataLoader(train, batch_size=config["batch_size"], shuffle=True, num_workers=0)
    test_loader = DataLoader(test, batch_size=config["batch_size"], num_workers=0)
    model = nn.Sequential(
        nn.Conv2d(3, 32, 3, padding=1),
        nn.ReLU(),
        nn.MaxPool2d(2),
        nn.Conv2d(32, 64, 3, padding=1),
        nn.ReLU(),
        nn.MaxPool2d(2),
        nn.Conv2d(64, 128, 3, padding=1),
        nn.ReLU(),
        nn.AdaptiveAvgPool2d(1),
        nn.Flatten(),
        nn.Linear(128, 10),
    ).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=config["learning_rate"])
    criterion = nn.CrossEntropyLoss()
    history = []
    started = time.perf_counter()
    for epoch in range(1, config["epochs"] + 1):
        model.train()
        loss_sum = 0.0
        for images, labels in train_loader:
            images, labels = images.to(device), labels.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = criterion(model(images), labels)
            loss.backward()
            optimizer.step()
            loss_sum += loss.detach().item() * labels.size(0)
        model.eval()
        correct = 0
        with torch.no_grad():
            for images, labels in test_loader:
                images, labels = images.to(device), labels.to(device)
                correct += (model(images).argmax(1) == labels).sum().item()
        metrics = {
            "epoch": epoch,
            "train_loss": loss_sum / len(train),
            "test_accuracy": correct / len(test),
        }
        history.append(metrics)
        print(json.dumps(metrics), flush=True)
    if device.type == "cuda":
        torch.cuda.synchronize()
    report = {
        "device": torch.cuda.get_device_name(0) if device.type == "cuda" else "cpu",
        "torch_version": str(torch.__version__),
        "seconds": time.perf_counter() - started,
        "classes": train.classes,
        "config": config,
        "epochs": history,
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    torch.save({"model": model.state_dict(), "classes": train.classes}, args.out / "model.pt")


if __name__ == "__main__":
    main()
