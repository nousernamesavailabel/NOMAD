# Terminal, SCP and RDP

Everything for talking to devices and servers, sharing the same saved sessions and credentials.

![Two sessions side by side on the Terminal page](screenshots/terminal.png)

**On this page**

- [Sessions](#sessions)
- [Saved credentials](#saved-credentials)
- [Work with many devices](#work-with-many-devices)
- [Stay connected](#connection-options)
- [Save a device's config](#save-a-devices-config)
- [Security](#security)
- [Serial](#serial)
- [EVE-NG consoles](#eve-ng-consoles)
- [Keys](#keys)
- [Import, export and backup](#import-export-and-backup)
- [SCP](#scp)
- [RDP](#rdp)

## Sessions

- **Sessions** are saved in folders. Import them from PuTTY, a SecureCRT export or an [Ansible inventory](#import-sessions-from-an-ansible-inventory), or [share them](#share-sessions-with-other-people) with other NOMAD users without your logins.
- **Quick connect** takes `admin@10.0.0.1`, `telnet 10.0.0.5`, `raw 10.0.0.9:9100` or `COM3:115200`.
- Press **Connect** beside quick connect, or press Enter. With **Serial** picked, quick connect lists this computer's COM ports instead, with the speed, line settings and Connect on a line under it (see [Serial](#serial)).
- **Recent** at the top of the list keeps your last 10 connections.
- **Layout** tiles sessions side by side, stacked, or in a 2 × 2 or 3 × 2 grid. Drag tabs between panes and windows.
- **Pop out** any tab into its own window (right-click the tab).

**Copy and paste** work as in PuTTY:

| Action | Result |
| --- | --- |
| Drag over text | Copies it |
| Double-click | Copies a word |
| Triple-click, or a click straight after a double-click | Copies the whole line |
| Right-click | Pastes |

## Saved credentials

Save a user name and password (or SSH key) once under a name, such as TACACS or Domain Admin, then choose it in SSH, SCP and RDP sessions instead of typing the login again.

- **Tools** > **Saved Credentials...** adds, edits and deletes them from any page.
- **Credential** sits at the top of the session editor's SSH section and above Username in the RDP editor. **Typed for this session** goes back to the session's own login.
- Mark one **Use for New Sessions** and every new SSH or RDP session starts with it. The first one you make is marked automatically.
- Changing a credential, such as after a password change, updates every session using it.
- Deleting a credential leaves its sessions with its user name and password as their own.
- Right-click a session for **Credential**, or select several for **Use Credential**.

An SSH connection with no user name (quick connect, or **Connect** > **SSH** on a host with no saved session) asks which saved credential to use, starting on the default. You can also type a user name instead. **Recent** reopens it the same way.

Credentials are encrypted like saved passwords, and travel in NOMAD backups.

## Work with many devices

- **Send to All** sends a command (or Ctrl+C, Ctrl+Z, Ctrl+Shift+6...) to the sessions on screen. Pick **All connected sessions** or **This window's sessions** in the drop-down to reach more.
  - Press **?** at the end of the line to get each device's help, and **Tab** to complete the last word. NOMAD sends the line and the key without Enter, then puts the device's line back in the box (the completed word after Tab), so you can carry on typing. A ? in the middle of the line is typed in the box.
- **Type in All** mirrors your typing.
- **Command buttons** send saved commands or blocks of configuration with one click, or with Ctrl+1 to Ctrl+9 (even with the Buttons bar hidden). To change a button's order and hotkey, drag it, or right-click it > Move to Position.
- **Keyword highlighting** colors down, err-disabled, % Invalid, up, and IP and MAC addresses. Change the rules in **View** > **Terminal Keyword Highlighting...**, or right-click a session's tab and click **Keyword Highlighting...** (this also works in a popped-out session window).

## Connection options

- **Line delay** (per session) keeps slow consoles from dropping pasted text.
- **Reconnect automatically** when a device reloads.
- **Anti-idle** keystrokes keep exec-timeout from logging you out.
- **Log Session...**, beside Save Config..., saves a plain-text session log. The button changes to **Stop Logging** while recording, and **Ctrl+S** does the same.
- The saved session's **Logging** option starts logging automatically in its folder when you connect.

## Login commands

Login commands are typed into a session by NOMAD every time it connects, including after it reconnects automatically. Use them for commands you always run first, such as `terminal monitor` or `terminal length 0`.

NOMAD waits for the device's prompt (such as `sw1#`, `sw1>` or `user@host:~$`) before it sends anything. On Telnet or a console, that means the commands go after you've logged in, never into the Username or Password prompt. Each command after the first waits for the prompt to come back. If it doesn't come back within 30 seconds, the rest are skipped and the session says so.

To set the commands every session sends:

1. Click **View** > **Terminal Login Commands...**, or right-click a session's tab and click **Default Login Commands...**.
2. Type one command per line.
3. Click **Save**.

To give one session different commands, or none:

1. Edit the session.
2. Under **Sending and Staying Connected**, change **Login commands** to **Send its own commands** or **Send nothing**.
3. If you chose its own commands, type them in the box below, one per line.
4. Click **Save**.

Quick connections use the default commands. While a session is waiting to send them, the status line says so, and right-clicking its tab offers **Skip Login Commands**. Once it's connected, **Send Login Commands** on the same menu sends them again.

## Save a device's config

**Save Config...** saves the complete running configuration to your workstation as a timestamped `.cfg` file, or a name you choose.

1. Start at the device's exec prompt, with permission to read the full config.
2. Click **Save Config...** (or press **Ctrl+Shift+S**, or right-click the session tab).
3. Pick Cisco IOS / IOS XE / NX-OS / Arista EOS, Cisco ASA, Juniper Junos, or a custom command.
4. Choose where to save.

Notes:

- Cisco profiles turn off paging for the session, and Junos uses `no-more`. Turn off paging yourself before a custom command.
- Capture is independent of scrollback and finishes when the device prompt returns.
- **Cancel Save** (or Ctrl+Shift+S again) interrupts it.
- A disconnect, command error or five-minute timeout leaves the destination unchanged.
- It stays in that session even with Send to All on.
- A copy also goes in the [config archive](editor.md#the-config-archive) on the Editor page. Right-click the session tab, then **Open Saved Config in Editor** to open it there.

## Security

- SSH logs in with a password, an OpenSSH private key, or Pageant/SSH agent.
- Saved passwords are encrypted for your Windows account (DPAPI). Add a **master password** (AES-256) for more protection.
- A YubiKey or another FIDO2 security key can unlock the master password instead of typing it. See below.
- Host keys are remembered, and NOMAD warns if one changes.
- Older switches that only speak SHA-1 SSH algorithms still connect.

## Unlocking with a security key

A YubiKey or another FIDO2 security key can unlock your saved passwords instead of the master password. You touch the key and enter its PIN. The master password still works, so keep it as a backup in case you lose the key.

1. Set a master password first: **Tools** > **Saved Password Protection...** > **Set Master Password...**
2. In the same window, click **Add Security Key...** and give the key a name.
3. Windows asks for the key twice: once to set it up and once to check that it works. Each time, touch the key and enter its PIN. If the key has no PIN yet, Windows helps you set one.
4. The next time NOMAD asks for the master password, click **Use Security Key**.

You can add a spare key the same way. To stop a key from unlocking NOMAD, select it and click **Remove**. Removing the master password also removes its security keys. The key needs FIDO2 with hmac-secret, which YubiKey 5 and Security Key series keys have.

## Serial

Serial sessions list the COM ports present, and can send a break (for Cisco ROMMON).

To connect to a console cable without saving a session:

1. Pick **Serial** in the list beside quick connect.
2. Plug in the console cable. NOMAD watches for new COM ports while Serial is picked, picks the new one, and says which it found. You can also pick a port from the list or type one, such as `COM3`.
3. Pick the speed under it. Most switch and router consoles use 9600.
4. The button beside the speed shows the line settings, such as **8N1** (8 data bits, no parity, 1 stop bit). Most consoles use 8N1, so you can leave it. Click it to change the data bits, parity, stop bits, flow control or what Enter sends, or to show what you type for a device that doesn't echo.
5. Press **Connect**.

NOMAD says when the chosen port is unplugged, and when it can't find any COM ports. A COM port can only be open once. If the port is already open in a NOMAD tab, Connect switches to that tab. To open it with other settings, disconnect that tab first.

When the session list is hidden, the **Sessions** menu beside the tabs has **Serial Console...**. It opens a window with the same settings and a Connect button.

## EVE-NG consoles

NOMAD can open the consoles you click in EVE-NG's web page as tabs, in place of PuTTY. EVE-NG opens a console with a telnet:// link, and Windows sends that link to its telnet app, which the EVE-NG Windows Integration Pack sets to PuTTY.

1. In NOMAD, tick **Tools** > **Open Telnet Links in NOMAD (EVE-NG Consoles)**.
2. In EVE-NG, pick **Native console** (not HTML5).
3. Click a node. The first time, Windows asks how to open the link. Pick **NOMAD** and click **Always**. Windows asks once because it doesn't let programs choose this for you.
4. The console opens as a tab on the Terminal page, and NOMAD comes to the front. If NOMAD isn't open, it starts first.

You can also make the choice in Windows Settings: **Tools** > **Pick NOMAD for Telnet Links in Windows...** opens Default apps on NOMAD's page, where you set TELNET to NOMAD. That menu item only shows while Windows still wants NOMAD picked.

Each tab is named with the node's address and port until the device shows a prompt, such as `R5#`. The tab then takes the device's name. These tabs don't send login commands, because a console may be booting or in config mode. Clicking a node whose console is already open goes to its tab, and reconnects it if it was disconnected.

To go back to PuTTY, untick the same menu item. NOMAD puts back what was there before. If you picked NOMAD in Windows, Windows asks again which app to use at the next click. Pick PuTTY and click **Always**.

Some things to know:

- Only your Windows account's settings change. No administrator rights are needed.
- A new version of NOMAD points the links at itself the first time it starts, and keeps your choice of NOMAD in Windows.
- With NOMAD open, a click opens its tab straight away. The NOMAD exe takes a few seconds to unpack when it starts, so the links go to a small opener, `nomad-link.exe` in `%LOCALAPPDATA%\NOMAD`. It passes the link to the open NOMAD, or starts NOMAD if it isn't open.
- If you picked another telnet app in Windows Settings > **Default apps**, that choice comes first until you pick NOMAD.
- Firefox can keep its own app for telnet links. Check that **Settings** > **Applications** > **telnet** is set to **Use system default**.
- NOMAD only opens telnet links this way. VNC and Wireshark capture links still open in UltraVNC and Wireshark.

## Keys

- **Ctrl+Shift+F** finds text, **Shift+PgUp** scrolls back, and **Ctrl+mouse wheel** zooms.
- **Ctrl+Shift+A** selects all the output, scrollback included, and copies it. You can also right-click the session's tab and choose **Select All**. Ctrl+A on its own still goes to the device.
- In a full-screen program such as Claude Code, less or tmux, the mouse wheel scrolls the program. Hold **Shift** while turning the wheel to scroll NOMAD's scrollback instead.
- Keys like Ctrl+B and F5 go to the device, not to NOMAD. So do **Ctrl+W** (nano's Where Is, the shell's delete-word), **Ctrl+L**, **Ctrl+C** and **Ctrl+R**.
- Close a terminal session with its tab's close button.

See the [keyboard guide](keyboard-shortcuts.md) for the rest.

## Import, export and backup

**File** > **Export SSH Sessions to SecureCRT...** writes an XML file for SecureCRT's **Tools** > **Import Settings from XML File**.

- It includes folders, hosts, ports, usernames, notes, private key paths and saved SSH passwords.
- When passwords are present, unlock NOMAD if needed, then enter and confirm the destination SecureCRT configuration passphrase.
- Passwords are encrypted in SecureCRT's salted `03:` format, so the destination must use the same passphrase before importing.
- It doesn't change SecureCRT's global security settings.
- Private key contents and saved key passphrases are excluded.

### Share sessions with other people

You can give other people your sessions without giving them your logins. The shared file has where and how each session connects, but no passwords, keys or user names.

To share sessions:

1. Click **File** > **Export Sessions to Share...**. You can also right-click sessions or a folder on the Terminal, SCP or RDP page and click **Export to Share...**.
2. Tick the sessions and folders to share.
3. Untick **Include notes** if your session notes might have something private in them.
4. Leave **Suggest credential names** ticked to write the name of the credential each session uses, such as TACACS. Only the name goes in the file.
5. Click **Export...** and save the `.json` file.

The file still lists your host names and addresses, so share it only with people who should have them.

To import shared sessions:

1. Click **File** > **Import Shared Sessions...**, or right-click the session list and click **Import Shared Sessions...**.
2. Pick the file.
3. Check **Import into folder**. The sessions keep their own folders inside it.
4. Pick the **Credential for all**. Every SSH and Remote Desktop session logs in with it. Click **New Credential...** to make one.
5. Change any session that logs in differently in its **Credential** column. To change several at once, select them, right-click, and click **Set Credential**. A changed session is shown in bold.
6. Click **Import**.

Notes:

- With **Match credentials by name** ticked, a session starts on your credential with the same name as the one it used where it was exported.
- **Ask when connecting** saves the session with no login, and NOMAD asks for one when you connect.
- Remote Desktop sessions can only use a credential with a password.
- Telnet, serial and raw TCP sessions don't use credentials.
- If you already have a session with the same folder, name, host and protocol, the **Already saved** column lets you skip it, update its settings while keeping your login, or keep both.
- Untick a session to leave it out.

### Import sessions from an Ansible inventory

You can turn an Ansible inventory into saved sessions. NOMAD reads YAML and INI inventory files, the JSON that `ansible-inventory --list` prints, and inventory folders with their `group_vars` and `host_vars`. For a dynamic inventory (a plugin such as AWS or NetBox), run `ansible-inventory -i <inventory> --list > inventory.json` on your control node and import that file.

To import an inventory:

1. Click **File** > **Import Sessions from Ansible...**. You can also right-click the session list and click **Import from Ansible Inventory...**, or click **Import as Sessions...** on the Ansible Inventory page. To import into a folder you already have, right-click it and click **Import Ansible Inventory Here...**.
2. Click **File...** or **Folder...** and pick the inventory.
3. Check **Import into folder**. It starts as `Ansible/` and the inventory's name.
4. Under **Sessions to import**, untick any session or folder you don't want. Unticking a folder leaves out everything in it.
5. Arrange the sessions the way you want them. Drag a session or a folder onto another folder to move it, or onto empty space to put it in the import folder itself. Right-click a folder to rename it, make a folder inside it, or remove it. A folder that only sets `ansible_network_os` (such as `ios`) is a good one to remove.
6. Check each host's **Protocol**. To change all the hosts in a folder at once, right-click the folder and click **Set Protocol**.
7. Pick the **Credential for all**, and change any host that logs in differently in its **Credential** column.
8. Click **Import**.

Notes:

- A host gets a session in every group it's in. A host in `site1/core` and in `ios` gets one session in each folder. Untick one of them to import just the other.
- When you remove a folder, its sessions move up into the folder above it. A host that also has a session ticked in another folder just loses the one in the removed folder.
- Click **Undo** (or press Ctrl+Z) to take back the last move, rename or tick. Click **Reset** to put every session back in its group's folder.
- NOMAD remembers how you arranged an inventory when you import it. The next time you import it, the sessions start where you put them, and new hosts follow their group (so a new host in a group you renamed goes in the renamed folder).
- Unticking a host in the list on the right leaves out all its sessions.
- Each session connects to the host's `ansible_host`, or to its inventory name if that isn't set. The port comes from `ansible_port` when it's the SSH port.
- The protocol starts from `ansible_connection`. `network_cli`, `ssh`, `netconf` and `httpapi` become SSH, `winrm` and `psrp` become Remote Desktop, and `local` and `docker` hosts are skipped.
- No passwords are read from the inventory. A host's `ansible_user` is the user name NOMAD asks the password for when the host has no credential.
- Values that are encrypted with Ansible Vault are left out.
- Simple templates such as `{{ inventory_hostname }}.corp` are filled in. Anything NOMAD can't fill in is listed in the **Problems** column, and the host connects to its inventory name.
- Each session's notes list its groups, its `ansible_network_os` and its other host variables, except anything that looks like a password, key or token.
- Ranges like `web[01:20]` are expanded. NOMAD warns you when one range makes more than 500 hosts.

To bring the sessions up to date after the inventory changes, import it again into the same folder. NOMAD starts with the inventory you imported last.

- Hosts already saved show **Skip**, **Replace settings, keep my login** or **Keep both** in the **Already saved** column.
- Sessions in the import folder that aren't in the inventory any more are listed under **No longer in the inventory**. Tick the ones to delete. Unticked ones are left alone.

### Back up and restore

**File** > **Export / Import NOMAD Terminal Settings and Sessions...** saves or restores a password-protected `.nomad` backup.

- It includes all saved sessions and credentials, RDP sessions, empty folders, recent connections, command buttons, highlighting, Terminal/SCP preferences and text scale.
- Import replaces these settings after confirmation, and protects credentials with the destination's Windows account and current master password.
- Keep the backup password to restore on another computer.
- Private keys and logs stay as external files. Live connections aren't part of the backup.

## SCP

A WinSCP-style file manager using the same saved sessions.

| Key | Action |
| --- | --- |
| Drag, or F5 | Copy between your computer and the server |
| F4 | Edit a remote file in place |
| F2 | Rename |
| F7 | Make a folder |
| F8 | Delete |

- **Permissions:** change permissions and owners (chmod and chown).
- **Work as Root** (sudo) browses, copies and edits as root.
- **Transfers** queue with progress, can be paused and resumed, and can be checked with SHA-256.
- **Synchronize** compares a local and a remote folder and copies the differences.
- **Edit With** opens a remote file in a program on your computer. NOMAD uploads it again each time you save it there. **Windows' Default Program** uses the program Windows edits that kind of file with. It's never used for a file Windows would run instead of open (a program, script, installer or shortcut): NOMAD offers Notepad or a program you choose instead. A file too big for the built-in editor opens in the program you chose with **Choose Program...**, and NOMAD asks you to choose one first if you haven't.
- A file whose name Windows can't use (with `\` or `:` in it, for example) isn't copied to your computer. It shows as **Failed** in the queue, with the reason.

## RDP

The **RDP** page keeps saved Remote Desktop sessions and launches Windows' built-in Remote Desktop Connection. It has its own session folders, and uses NOMAD's shared password vault.

### Create a session

Give it a computer name or IP address, port and username (`DOMAIN\user` or `user@domain`), and optionally remember its password.

### Launch

- Double-click a session or click **Launch**.
- **Quick connect** accepts `host`, `host:3390` or `[IPv6]:3389`. With saved credentials, it asks which one to log in with, the default first.
- Recent launches can be saved as sessions.

The full-width list shows addresses, usernames, password status, display mode and last launch.

### Display options

Full screen, window size and all monitors, plus clipboard, audio and administrative sessions. Windows policies may still require interactive sign-in.

### How passwords are handled

- NOMAD hands passwords to the client in an encrypted temporary `.rdp` file, normally deleted after one minute.
- Files left by an interrupted launch expire after 24 hours, and are cleaned up next time the RDP page starts or launches a connection.
- Closing NOMAD leaves Remote Desktop windows running.
- Encrypted NOMAD backups include RDP sessions, credentials and page preferences.
