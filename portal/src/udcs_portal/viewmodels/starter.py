"""The code the "Write code" page starts with. The portal only shows and stores it."""

STARTER = '''\
"""Fit a small neural network and save the results in out/."""

import json
import time
from pathlib import Path

import torch
from torch import nn

# A GPU job should print "cuda" here. "cpu" means PyTorch found no usable GPU.
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
name = torch.cuda.get_device_name(device) if device.type == "cuda" else "CPU"
print(f"device: {device} ({name})", flush=True)

torch.manual_seed(0)
x = torch.linspace(-3, 3, 4096, device=device).unsqueeze(1)
y = torch.sin(2 * x)

model = nn.Sequential(nn.Linear(1, 64), nn.Tanh(), nn.Linear(64, 64), nn.Tanh(), nn.Linear(64, 1))
model = model.to(device)
optimizer = torch.optim.Adam(model.parameters(), lr=0.01)

started = time.perf_counter()
for step in range(1, 501):
    optimizer.zero_grad()
    loss = nn.functional.mse_loss(model(x), y)
    loss.backward()
    optimizer.step()
    if step % 100 == 0:
        print(f"step {step}: loss {loss.item():.6f}", flush=True)

# Only files under out/ are kept. There is no network access.
out = Path("out")
out.mkdir(exist_ok=True)
result = {
    "device": str(device),
    "device_name": name,
    "final_loss": loss.item(),
    "seconds": time.perf_counter() - started,
}
(out / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
torch.save(model.state_dict(), out / "model.pt")
print("saved out/result.json and out/model.pt", flush=True)
'''
