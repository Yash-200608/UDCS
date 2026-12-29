from udcs_shared.packages import PackageKind, PackageManifest, PackagePolicy, policy_problems


def _manifest(kind: str, count: int, **extra) -> PackageManifest:
    files = [{"path": f"f{i:06}", "sha256": "0" * 64, "size": 1} for i in range(count)]
    return PackageManifest.model_validate(
        {"schema_version": 1, "kind": kind, "name": "x", "version": "1", "files": files, **extra}
    )


ENV = {"lock": [{"name": "a", "version": "1"}], "platform": "win_amd64"}


def test_file_limits_are_per_kind():
    policy = PackagePolicy()
    assert policy.file_limit(PackageKind.ENVIRONMENT) == 50_000
    assert policy.file_limit(PackageKind.DATASET) == 10_000
    assert policy.file_limit(PackageKind.PACKAGE) == 10_000
    assert policy.max_environment_bytes == 8 * 2**30


def test_environment_may_hold_a_pytorch_sized_file_count_but_a_dataset_may_not():
    policy = PackagePolicy()
    assert policy_problems(_manifest("environment", 21_129, **ENV), policy) == []
    assert policy_problems(_manifest("environment", 50_001, **ENV), policy) == [
        "more than 50000 files"
    ]
    assert policy_problems(_manifest("dataset", 10_001), policy) == ["more than 10000 files"]


def test_old_policy_json_still_loads():
    assert PackagePolicy.model_validate({"max_files": 5}).max_environment_files == 50_000


def _sized(kind: str, size: int, **extra) -> PackageManifest:
    files = [{"path": "lib.dll", "sha256": "0" * 64, "size": size}]
    return PackageManifest.model_validate(
        {"schema_version": 1, "kind": kind, "name": "x", "version": "1", "files": files, **extra}
    )


def test_only_environments_may_hold_files_above_the_file_limit():
    policy = PackagePolicy()
    dll = 1_060_440_576  # torch_cuda.dll, torch 2.14.1+cu126
    assert policy.max_file_bytes == 256 * 2**20
    assert policy_problems(_sized("environment", dll, **ENV), policy) == []
    assert policy_problems(_sized("environment", 2 * 2**30 + 1, **ENV), policy) == [
        f"file over {2 * 2**30} bytes: lib.dll"
    ]
    assert policy_problems(_sized("dataset", dll), policy) == [
        f"file over {256 * 2**20} bytes: lib.dll"
    ]
    files = [{"path": p, "sha256": "0" * 64, "size": n} for p, n in (("lib.dll", dll), ("m.py", 1))]
    package = PackageManifest.model_validate(
        {
            "schema_version": 1,
            "kind": "package",
            "name": "x",
            "version": "1",
            "files": files,
            "entry": {"script": "m.py"},
        }
    )
    assert f"file over {256 * 2**20} bytes: lib.dll" in policy_problems(package, policy)


def test_a_raised_general_file_limit_still_applies_to_environments():
    policy = PackagePolicy(max_file_bytes=3 * 2**30, max_environment_bytes=8 * 2**30)
    assert policy_problems(_sized("environment", 3 * 2**30, **ENV), policy) == []
