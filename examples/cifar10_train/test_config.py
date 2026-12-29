"""Dependency-free tests for the example's configuration reader."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("cifar_train", Path(__file__).parent / "src/train.py")
train = importlib.util.module_from_spec(spec)
spec.loader.exec_module(train)


class ConfigTests(unittest.TestCase):
    def test_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(train.read_config(Path(directory) / "missing.json")["epochs"], 5)

    def test_override_and_invalid_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"epochs": 2}), encoding="utf-8")
            self.assertEqual(train.read_config(path)["epochs"], 2)
            path.write_text(json.dumps({"batch_size": 0}), encoding="utf-8")
            with self.assertRaises(ValueError):
                train.read_config(path)


if __name__ == "__main__":
    unittest.main()
