"""Independent review quality comparisons use identical cohorts."""
from scripts.field_review import measure, release_ok


def sample(key, label):
    votes = [dict(snapshot="a"*64, scope="web", label=label, reviewer=r, ref=key)
             for r in ("one", "two")]
    return dict(app="example", id=key, snapshot="a"*64, scope="web", split="eval",
                votes=votes, detected=label=="defect", approved=label=="safe", complete=True)


def test_same_size_is_not_same_cohort():
    bad, good = sample("1","defect"), sample("2","safe")
    ref = measure([bad, good])
    assert release_ok(measure([good, bad]), ref)
    assert not release_ok(measure([bad, sample("3","safe")]), ref)
    assert not release_ok(measure([bad, sample("2","defect")]), ref)
    assert not release_ok(measure([bad, dict(good, complete=False)]), ref)
    assert not release_ok(measure([bad, dict(good, approved=False)]), ref)
    assert not release_ok(measure([bad, dict(good, approved=None)]), ref)
    assert not release_ok(measure([bad, dict(good, votes=good["votes"][:1])]), ref)
    assert not release_ok(ref, {"counts":ref["counts"]})
    assert ref["rates"]["recall"] == 1 and ref["rates"]["false_positive_rate"] == 0


def test_no_silent_acquittal_on_incomplete_or_duplicate_review():
    bad, good = sample("1","defect"), sample("2","safe")
    result = measure([dict(bad, complete=False,approved=True),good])
    assert result["counts"]["unsafe_approval"] == 1
    assert result["rates"]["incomplete_rate"] == .5
    bad["votes"][1]["reviewer"]=" ONE "
    assert measure([bad,good])["counts"]["pending"] == 1


def test_pending_does_not_hide_incomplete_scans():
    row = sample("1", "defect")
    for votes in (None, [], [None], row["votes"][:1]):
        result = measure([dict(row, votes=votes, complete=False)])
        assert result["rates"]["incomplete_rate"] == 1
        assert result["counts"]["pending"] == 1
    extra = dict(row["votes"][0], reviewer="third", label="safe", role="arbiter")
    assert measure([dict(row, votes=[*row["votes"], extra])])["counts"]["disputed"] == 1


def test_totals_cannot_hide_one_lost_detection():
    a, b, c = sample("a", "defect"), sample("b", "defect"), sample("c", "safe")
    ref = measure([a, dict(b, detected=False), c])
    assert not release_ok(measure([dict(a, detected=False), b, c]), ref)


def test_private_release_needs_negatives_and_no_regression():
    import pytest
    from scripts.field_review import private_check
    hit = dict(sample("1", "defect"), severity="high", confidence="confirmed", decision="block")
    normal = sample("2","safe")
    cohort = [hit, normal]
    assert private_check(cohort,cohort)["release"]
    assert not private_check([hit],[hit])["release"]
    for change in (dict(detected=False),dict(confidence="likely"),dict(decision="warn"),
                   dict(severity="medium"),dict(complete=False),dict(profile="different")):
        assert not private_check(cohort,[{**hit,**change},normal])["release"]
    with pytest.raises(ValueError):
        private_check([dict(hit,split="dev")],cohort)
