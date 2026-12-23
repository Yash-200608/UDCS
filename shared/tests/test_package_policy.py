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
