import pytest

from nomad.terminal.model import LogCleaner, Position, TerminalModel, encode_key, encode_paste
from nomad.terminal.telnet import BINARY, DO, DONT, ECHO, IAC, NAWS, SB, SE, SGA, TTYPE, WILL, WONT, TelnetProtocol, \
    escape


def lines(model):
    return [model.line_text(index) for index in range(model.line_count)]


def test_scrollback_keeps_lines_that_scroll_off():
    model = TerminalModel(20, 3, scrollback=100)
    model.feed(b"one\r\ntwo\r\nthree\r\nfour\r\nfive")
    assert model.history_length == 2 and lines(model) == ["one", "two", "three", "four", "five"]
    model.clear_scrollback()
    assert lines(model) == ["three", "four", "five"]


def test_alternate_screen_restores_the_main_screen():
    model = TerminalModel(20, 3, scrollback=100)
    model.feed(b"prompt> ls\r\nfile1\r\nprompt> ")
    model.feed(b"\x1b[?1049h\x1b[Hvim\r\nlines\r\nthat\r\nscroll\r\naway")
    assert model.screen.alternate and model.history_length == 0  # Full-screen output stays out of the history
    model.feed(b"\x1b[?1049l")
    assert not model.screen.alternate
    assert lines(model) == ["prompt> ls", "file1", "prompt>"] and model.cursor_position() == Position(2, 8)


def test_replies_to_device_queries():
    replies = []
    model = TerminalModel(20, 5, respond=replies.append)
    model.feed(b"ab\x1b[6n")
    assert replies == ["\x1b[1;3R"]  # Cursor position report


def test_modes_and_split_characters():
    model = TerminalModel(20, 3)
    assert not model.application_cursor
    model.feed(b"\x1b[?1h\x1b[?2004h")
    assert model.application_cursor and model.bracketed_paste
    model.feed("é".encode()[:1])
    model.feed("é".encode()[1:])  # A character split across two reads
    assert model.line(0)[0].data == "é"


def test_selection_words_lines_and_find():
    model = TerminalModel(30, 3)
    model.feed(b"interface Gi1/0/24\r\n description uplink\r\nend")
    assert model.text_between(Position(0, 10), Position(1, 11)) == "Gi1/0/24\n description"
    assert model.word_at(Position(0, 12)) == (Position(0, 10), Position(0, 17))
    assert model.line_at(Position(0, 12)) == (Position(0, 0), Position(0, 17))
    assert model.text_between(*model.line_at(Position(1, 25))) == " description uplink"
    assert model.line_at(Position(2, 10)) == (Position(2, 0), Position(2, 2))  # Past the text still takes the line
    assert model.find("UPLINK") == Position(1, 13)
    assert model.find("i", before=Position(1, 13)) == Position(1, 9)
    assert model.find("interface", before=Position(0, 0)) is None and model.find("missing") is None


@pytest.mark.parametrize("arguments, expected", [
    (dict(key="Up"), "\x1b[A"), (dict(key="Up", application_cursor=True), "\x1bOA"),
    (dict(key="Left", ctrl=True), "\x1b[1;5D"), (dict(key="Home"), "\x1b[H"), (dict(key="F5"), "\x1b[15~"),
    (dict(key="Backspace"), "\x7f"), (dict(key="Backspace", backspace_delete=False), "\x08"),
    (dict(key="Enter"), "\r"), (dict(key="Enter", enter="\r\n"), "\r\n"), (dict(key="Delete"), "\x1b[3~"),
    (dict(key="", text="c", ctrl=True), "\x03"), (dict(key="", text="Z", ctrl=True), "\x1a"),
    (dict(key="", text="[", ctrl=True), "\x1b"), (dict(key="", text=" ", ctrl=True), "\x00"),
    (dict(key="", text="b", alt=True), "\x1bb"), (dict(key="", text="@", ctrl=True, alt=True), "@"),
    (dict(key="", text="x"), "x"), (dict(key="Shift"), ""),
])
def test_encode_key(arguments, expected):
    assert encode_key(**arguments) == expected


def test_encode_paste():
    assert encode_paste("conf t\r\nint gi1\nexit") == "conf t\rint gi1\rexit"
    assert encode_paste("a\nb", bracketed=True) == "\x1b[200~a\rb\x1b[201~"


def test_log_cleaner():
    cleaner = LogCleaner()
    assert cleaner.clean("\x1b[1;31mError\x1b[0m: down\r\nnext\x1b[") == "Error: down\nnext"
    assert cleaner.clean("0mline\x07\r\n") == "line\n"  # The escape split across chunks is still removed
    assert cleaner.clean("\x1b]0;window title\x07after\r\nprogress\rdone\r\n") == "after\nprogressdone\n"


def test_telnet_negotiation():
    protocol = TelnetProtocol("xterm", (120, 40))
    shown, replies = protocol.feed(bytes([IAC, DO, NAWS, IAC, DO, TTYPE, IAC, WILL, ECHO, IAC, WILL, SGA,
                                          IAC, DO, 39]) + b"Username: ")
    assert shown == b"Username: " and protocol.server_echoes
    assert bytes([IAC, WILL, NAWS, IAC, SB, NAWS, 0, 120, 0, 40, IAC, SE]) in replies
    assert bytes([IAC, WILL, TTYPE]) in replies and bytes([IAC, DO, ECHO]) in replies
    assert bytes([IAC, WONT, 39]) in replies  # Refuses what it doesn't support
    shown, replies = protocol.feed(bytes([IAC, SB, TTYPE, 1, IAC, SE]))
    assert replies == bytes([IAC, SB, TTYPE, 0]) + b"XTERM" + bytes([IAC, SE])
    assert protocol.feed(bytes([IAC, DO, NAWS]))[1] == b""  # Doesn't repeat itself
    assert protocol.resize(80, 255) == bytes([IAC, SB, NAWS, 0, 80, 0, IAC, IAC, IAC, SE])  # 255 is doubled
    assert protocol.feed(bytes([IAC, IAC]) + b"x")[0] == bytes([255]) + b"x"
    protocol.feed(bytes([IAC, DONT, NAWS]))
    assert protocol.resize(100, 30) == b""
    assert protocol.feed(bytes([IAC, WONT, ECHO]))[0] == b"" and not protocol.server_echoes


def test_telnet_handles_commands_split_across_reads():
    protocol = TelnetProtocol()
    shown1, replies1 = protocol.feed(bytes([ord("a"), IAC]))
    shown2, replies2 = protocol.feed(bytes([DO, TTYPE, ord("b")]))
    assert shown1 + shown2 == b"ab" and replies2 == bytes([IAC, WILL, TTYPE])
    assert escape(b"\xffdata") == b"\xff\xffdata"


def test_telnet_option_can_be_switched_back_on():
    protocol = TelnetProtocol(size=(80, 24))
    assert protocol.feed(bytes([IAC, DO, NAWS]))[1].startswith(bytes([IAC, WILL, NAWS]))
    assert protocol.feed(bytes([IAC, DONT, NAWS]))[1] == bytes([IAC, WONT, NAWS])
    again = protocol.feed(bytes([IAC, DO, NAWS]))[1]
    assert again.startswith(bytes([IAC, WILL, NAWS])) and protocol.naws_agreed


def test_telnet_binary_mode_makes_enter_a_bare_cr():
    """EVE-NG's consoles (QEMU) ask for binary mode; in it CR LF would reach the device as two Enters."""
    protocol = TelnetProtocol()
    assert not protocol.sending_binary and escape(b"show ip int br\r\n") == b"show ip int br\r\n"
    shown, replies = protocol.feed(bytes([IAC, WILL, ECHO, IAC, WILL, SGA, IAC, WILL, BINARY, IAC, DO, BINARY]))
    assert bytes([IAC, DO, BINARY]) in replies and bytes([IAC, WILL, BINARY]) in replies
    assert protocol.sending_binary
    assert escape(b"show ip int br\r\n", protocol.sending_binary) == b"show ip int br\r"
    protocol.feed(bytes([IAC, DONT, BINARY]))
    assert not protocol.sending_binary


def screen(model):
    return [model.line_text(index) for index in range(model.history_length, model.line_count)]


def test_shrinking_with_room_to_spare_moves_nothing():
    """Opening the Buttons bar (or tiling) makes the terminal shorter: text above the prompt must stay put."""
    model = TerminalModel(20, 8, scrollback=100)
    model.feed(b"line1\r\nline2\r\nswitch#")
    model.resize(20, 5)
    assert screen(model)[:3] == ["line1", "line2", "switch#"] and model.history_length == 0
    assert (model.screen.cursor.y, model.screen.cursor.x) == (2, 7)  # Still on the prompt
    model.resize(20, 8)
    assert screen(model)[:3] == ["line1", "line2", "switch#"] and model.rows == 8


def test_shrinking_a_full_screen_keeps_the_prompt_and_growing_brings_lines_back():
    model = TerminalModel(20, 6, scrollback=100)
    model.feed(b"l1\r\nl2\r\nl3\r\nl4\r\nl5\r\nsw#")
    model.resize(20, 4)
    assert screen(model) == ["l3", "l4", "l5", "sw#"] and lines(model)[:2] == ["l1", "l2"]  # In the scrollback
    assert model.screen.cursor.y == 3
    model.resize(20, 6)
    assert screen(model) == ["l1", "l2", "l3", "l4", "l5", "sw#"] and model.history_length == 0
    model.feed(b"x\r\nnext#")  # Carries on normally afterwards
    assert screen(model)[-2:] == ["sw#x", "next#"] and lines(model)[0] == "l1"


def test_shrinking_the_alternate_screen_keeps_the_scrollback_clean():
    model = TerminalModel(20, 4, scrollback=100)
    model.feed(b"shell$ ")
    model.feed(b"\x1b[?1049h\x1b[4;1Hstatus")  # A full-screen program, writing on its last line
    model.resize(20, 3)
    assert model.history_length == 0 and model.screen.cursor.y == 2
    model.feed(b"\x1b[?1049l")
    assert screen(model)[0] == "shell$"


def test_clearing_the_screen_moves_it_into_the_scrollback():
    model = TerminalModel(20, 4, scrollback=100)
    model.feed(b"one\r\ntwo\r\nthree\r\n\x1b[2J\x1b[Hagain")  # A program clearing the screen to draw again
    assert lines(model) == ["one", "two", "three", "again", "", "", ""] and model.scrolled_out == 3
    model.feed(b"\x1b[H\x1b[2J\x1b[3J")  # clear: the scrollback goes too, as in xterm
    assert model.history_length == 0 and lines(model) == ["", "", "", ""]
    model.feed(b"\x1b[2J")  # A blank screen adds nothing
    assert model.history_length == 0


def test_alternate_screen_clears_stay_out_of_the_scrollback():
    model = TerminalModel(20, 3, scrollback=100)
    model.feed(b"prompt> \x1b[?1049h\x1b[Hframe 1\x1b[2J\x1b[Hframe 2")
    assert model.history_length == 0 and lines(model)[0] == "frame 2"


def test_scroll_up_and_down_commands():
    model = TerminalModel(20, 4, scrollback=100)
    model.feed(b"one\r\ntwo\r\nthree\r\nfour\x1b[2S")
    assert lines(model) == ["one", "two", "three", "four", "", ""] and model.history_length == 2
    assert model.cursor_position() == Position(5, 4)  # The cursor stays where it was on the screen
    model.feed(b"\x1b[T")
    assert lines(model)[2:] == ["", "three", "four", ""]
    model.feed(b"\x1b[2;3r\x1b[S")  # Inside a region: nothing leaves the screen, so nothing reaches the scrollback
    assert model.history_length == 2 and lines(model)[2:] == ["", "four", "", ""]


def test_region_below_a_header_keeps_its_lines_out_of_the_scrollback():
    model = TerminalModel(20, 4, scrollback=100)
    model.feed(b"header\x1b[2;4r\x1b[2;1Ha\r\nb\r\nc\r\nd\r\ne")
    assert model.history_length == 0 and lines(model) == ["header", "c", "d", "e"]


def test_mouse_wheel_goes_to_full_screen_programs():
    model = TerminalModel(80, 24)
    assert model.wheel(1) == ""  # A shell: the wheel scrolls NOMAD's scrollback
    model.feed(b"\x1b[?1049h")
    assert model.wheel(1) == "\x1b[A" * 3 and model.wheel(-1) == "\x1b[B" * 3  # less, man: arrow keys
    model.feed(b"\x1b[?1h")
    assert model.wheel(-2) == "\x1bOB" * 6
    model.feed(b"\x1b[?1000h")  # The program wants the mouse: wheel events where the pointer is
    assert model.wheel(1, 4, 2) == "\x1b[M" + chr(96) + chr(37) + chr(35)
    model.feed(b"\x1b[?1006h")
    assert model.wheel(-1, 4, 2) == "\x1b[<65;5;3M" and model.wheel(0) == ""
    model.feed(b"\x1b[?1000l\x1b[?1049l")
    assert model.wheel(1) == ""


def test_csi_commands_marked_with_less_equal_or_greater_are_left_out():
    replies = []
    model = TerminalModel(20, 4, respond=replies.append)
    model.feed(b"\x1b[>4;2m\x1b[>1u\x1b[=1;1uhi\x1b[<u")  # Claude Code's keyboard modes: no underline, no stray "u"
    char = model.screen.buffer[0][0]
    assert lines(model)[0] == "hi" and not char.underscore and not char.italics
    model.feed(b"\x1b[>4")  # Cut off between two pieces from the device
    model.feed(b";2m\x1b[")
    model.feed(b">c!")
    assert lines(model)[0] == "hi!" and not model.screen.buffer[0][2].underscore
    assert replies == ["\x1b[>1;10;0c"]  # Secondary device attributes get their own answer
    model.feed(b"\x1b[4mu\x1b[0m")  # Plain underline still works
    assert model.screen.buffer[0][3].underscore and lines(model)[0] == "hi!u"
