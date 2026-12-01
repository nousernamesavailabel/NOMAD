"""The SNMP credential library: which maps use each credential, and what choosing tribe maps does to theirs."""
from nomad.netmap import credlib
from nomad.netmap.credlib import ALL, ALL_TRIBE, CHOSEN, Entry, Library, Row, UseOn, local_key, tribe_key
from nomad.netmap.crawl import credentials_to_json
from nomad.snmpv3 import V3User

USER = V3User("nomad", "sha", "authpass1", "aes128", "privpass1")


def secrets(*communities, users=()):
    return credentials_to_json(list(communities), [], list(users))


def test_legacy_credentials_become_all_maps():
    legacy = credentials_to_json(["public", "corp"], [("10.1.0.0/16", "branch")], [USER], False)
    library = Library.from_legacy(legacy)
    assert [entry.use for entry in library.entries] == [ALL, ALL, ALL]
    assert library.credentials_for("any") == (["public", "corp"], [USER])
    assert library.overrides_for("any") == [("10.1.0.0/16", "branch")]  # Until a map has its own
    library.set_overrides("one", [])
    assert library.overrides_for("one") == [] and library.overrides_for("two") == [("10.1.0.0/16", "branch")]
    again = Library.from_json(library.to_json())
    assert again.credentials_for("x") == library.credentials_for("x") and again.overrides == {"one": []}


def test_chosen_credentials_only_on_their_maps():
    library = Library([Entry("public"), Entry("lab", CHOSEN, ["lab-map"]), Entry(USER, ALL_TRIBE)])
    assert library.credentials_for("lab-map") == (["public", "lab"], [USER])
    assert library.credentials_for("other") == (["public"], [USER])
    assert library.tribe_fallback() == (["public"], [USER])
    assert library.add("lab", "other")  # Used elsewhere: used here too
    assert library.credentials_for("other") == (["public", "lab"], [USER])
    assert not library.add("lab", "other")
    assert library.add("new", "other") and library.entries[0].key == "c:new"
    assert library.credentials_for("lab-map")[0] == ["public", "lab"]


def test_edits_made_on_changed_secrets():
    before = credentials_to_json(["a", "b"], [], [USER], True)
    after = credentials_to_json(["c", "a"], [("10.0.0.0/8", "c")], [V3User("nomad", "md5", "x" * 8, "none", "")],
                                False)
    edits = credlib.edits_between(before, after)
    assert credlib.apply_edits(before, edits) == after
    # Made on what the server has by then, someone else's change stays
    theirs = credentials_to_json(["a", "b", "theirs"], [], [USER], True)
    merged = credlib.apply_edits(theirs, edits)
    assert merged["communities"] == ["c", "a", "theirs"] and merged["v3_users"] == after["v3_users"]
    assert credlib.edits_between(after, after) == []


def plan_for(library, rows, tribe, here="local:open", extra_before=()):
    before = {entry.key: (entry.credential, library.use_of(entry, tribe), True) for entry in library.entries}
    before.update(dict(extra_before))
    return credlib.plan(library, before, rows, tribe, here)


def test_all_maps_plus_tribe_maps_shares_with_every_tribe_map_and_back():
    library = Library([Entry("public"), Entry("corp")])
    tribe = {1: secrets("public"), 2: secrets("corp")}  # Someone else put corp on map 2
    rows = [Row("c:public", "public", UseOn(ALL, frozenset([tribe_key(1)]))),
            Row("c:corp", "corp", UseOn(ALL_TRIBE, frozenset([tribe_key(2)])))]
    entries, edits = plan_for(library, rows, tribe)
    assert edits == {1: [credlib.add_edit("corp")]}  # Map 2 had it already
    corp = entries[1]
    assert corp.tribe_added == [1] and sorted(corp.tribe_done) == [1, 2]
    library.entries = entries
    tribe = {1: secrets("public", "corp"), 2: secrets("corp")}

    # Back to every map on this computer: off only where this computer put it
    rows[1] = Row("c:corp", "corp", UseOn(ALL, library.use_of(corp, tribe).maps))
    entries, edits = plan_for(library, rows, tribe)
    assert edits == {1: [credlib.remove_edit("c:corp")]} and entries[1].tribe_added == []


def test_choosing_maps_adds_and_takes_off():
    library = Library([Entry("lab", CHOSEN, ["open"])])
    tribe = {1: secrets("x"), 2: secrets("lab")}
    use = UseOn(CHOSEN, frozenset([local_key("open"), local_key("other"), tribe_key(1)]))
    entries, edits = plan_for(library, [Row("c:lab", "lab", use)], tribe)
    assert entries[0].local == ["open", "other"]
    assert edits == {1: [credlib.add_edit("lab")], 2: [credlib.remove_edit("c:lab")]}  # Unticked: taken off


def test_new_user_password_reaches_the_tribe_maps_it_is_on():
    new = V3User("nomad", "sha", "authpass2", "aes128", "privpass2")
    library = Library([Entry(USER, CHOSEN, [])])
    tribe = {1: secrets(users=[USER])}
    use = library.use_of(library.entries[0], tribe)
    entries, edits = plan_for(library, [Row("u:nomad", new, use)], tribe)
    assert edits == {1: [credlib.add_edit(new)]} and entries[0].credential == new


def test_others_credentials_on_the_tribe_map_open():
    library = Library([Entry("mine")])
    tribe = {1: secrets("theirs")}
    here = tribe_key(1)
    theirs = ("theirs", UseOn(CHOSEN, frozenset([here])), False)
    rows = [Row("c:mine", "mine", UseOn(ALL)), Row("c:theirs", "theirs", theirs[1])]
    entries, edits = plan_for(library, rows, tribe, here, {"c:theirs": theirs})
    assert [entry.key for entry in entries] == ["c:mine"] and edits == {}  # Left alone: not in the library
    entries, edits = plan_for(library, rows[:1], tribe, here, {"c:theirs": theirs})
    assert edits == {1: [credlib.remove_edit("c:theirs")]}  # Removed in the dialog: off the tribe map
    rows[1] = Row("c:theirs", "theirs", UseOn(ALL, theirs[1].maps))
    entries, edits = plan_for(library, rows, tribe, here, {"c:theirs": theirs})
    assert [entry.key for entry in entries] == ["c:mine", "c:theirs"] and edits == {}  # Kept, and here too


def test_removing_a_credential_leaves_others_tribe_maps_alone():
    library = Library([Entry("old", ALL, tribe_added=[1])])
    tribe = {1: secrets("old"), 2: secrets("old")}
    entries, edits = plan_for(library, [], tribe)
    assert entries == [] and edits == {1: [credlib.remove_edit("c:old")]}


def test_new_tribe_maps_get_all_tribe_credentials_once():
    library = Library([Entry("everywhere", ALL_TRIBE, tribe_done=[1]), Entry("local")])
    edits = library.give_to_tribe({1: secrets(), 2: secrets(), 3: secrets("everywhere")})
    assert edits == {2: [credlib.add_edit("everywhere")]}
    assert sorted(library.entries[0].tribe_done) == [1, 2, 3] and library.entries[0].tribe_added == [2]
    assert library.give_to_tribe({1: secrets(), 2: secrets(), 3: secrets()}) == {}  # Taken off by someone: stays off
