from scanner.recursive_scanner import ExclusionManager


def test_absolute_exclusions_match_descendants_not_prefix_siblings():
    exclusions = ExclusionManager()

    assert exclusions.should_exclude("/tmp/samples/specimen.exe")
    assert not exclusions.should_exclude("/tmpdir/samples/specimen.exe")


def test_relative_exclusions_match_exact_path_components():
    exclusions = ExclusionManager()

    assert exclusions.should_exclude("workspace/project/node_modules/package.exe")
    assert exclusions.should_exclude("workspace/project/.git/objects/pack.idx")
    assert not exclusions.should_exclude("workspace/project/node_modules_backup/package.exe")
    assert not exclusions.should_exclude("workspace/project/.gitconfig")


def test_custom_glob_exclusions_remain_supported():
    exclusions = ExclusionManager()
    exclusions.add_exclusion("*.cache")

    assert exclusions.should_exclude("workspace/project/model.cache")
    assert not exclusions.should_exclude("workspace/project/model.cache.exe")
