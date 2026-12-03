"""Choices in a menu that can run to hundreds: a few stay plain items, more become a search box over a scrolling list."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import Qt  # noqa: E402
from PyQt5.QtTest import QTest  # noqa: E402
from PyQt5.QtWidgets import QApplication, QMenu  # noqa: E402

from nomad.ui.menu_list import PLAIN_ITEMS, ROWS_SHOWN, ChoiceAction, add_choices, menu_list_of  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def many(count, ticked=None):
    return [(f"{number} VLAN{number:04d}", number, number == ticked) for number in range(1, count + 1)]


def shown_texts(box):
    return [item.text() for item in box.visible_items()]


def test_a_few_stay_plain_items_ticked_as_given(app):
    menu, picked = QMenu(), []
    add_choices(menu, many(PLAIN_ITEMS, ticked=3), picked.append)
    actions = menu.actions()
    assert len(actions) == PLAIN_ITEMS and all(isinstance(action, ChoiceAction) for action in actions)
    assert [action.isChecked() for action in actions[:4]] == [False, False, True, False]
    assert menu_list_of(menu) is None
    actions[9].trigger()
    assert picked == [10]


def test_in_a_right_click_menu_plain_items_run_after_exec(app):
    menu, picked, actions = QMenu(), [], {}
    add_choices(menu, [("10 USERS", (10, "lab"), None), ("20 VOICE", (20, "lab"), None)], picked.append, actions)
    first = menu.actions()[0]
    assert not first.isCheckable()
    first.trigger()  # Only exec_ returning it runs it
    assert picked == []
    actions[first]()
    assert picked == [(10, "lab")]


def test_many_become_a_scrolling_list_with_every_one_in_it(app):
    menu, picked = QMenu(), []
    add_choices(menu, many(400, ticked=250), picked.append, noun="VLANs")
    box = menu_list_of(menu)
    assert box is not None and len(menu.actions()) == 1
    assert box.list.count() == 400  # None left out
    assert box.search.placeholderText() == "Search 400 VLANs"
    assert box.list.height() < box.list.sizeHintForRow(0) * (ROWS_SHOWN + 2)  # Tall enough for some, then scrolls
    assert box.list.currentItem().text() == "250 VLAN0250" and box.list.currentItem().font().bold()
    box.pick_item(box.list.item(399))
    assert picked == [400]
    box.pick_item(box.list.item(0))  # Once chosen, the menu's done
    assert picked == [400]


def test_typing_filters_and_enter_picks_the_first_match(app):
    menu, picked = QMenu(), []
    add_choices(menu, many(400), picked.append)
    box = menu_list_of(menu)
    box.search.setText("vlan031")
    assert shown_texts(box) == [f"{number} VLAN{number:04d}" for number in range(310, 320)]
    box.search.setText("0399 399")  # Every word must match
    assert shown_texts(box) == ["399 VLAN0399"]
    QTest.keyClick(box.search, Qt.Key_Return)
    assert picked == [399]


def test_down_from_the_search_box_goes_into_the_list(app):
    menu, picked = QMenu(), []
    add_choices(menu, many(100), picked.append)
    box = menu_list_of(menu)
    box.search.setText("VLAN005")
    menu.show()
    QApplication.processEvents()
    box.search.setFocus()
    QTest.keyClick(box.search, Qt.Key_Down)
    assert box.list.hasFocus()
    QTest.keyClick(box.list, Qt.Key_Return)
    assert picked and picked[0] in range(50, 60)
    assert not menu.isVisible()  # Choosing closes the menu
