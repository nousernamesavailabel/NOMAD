# What's New

The short version of CHANGELOG.md, shown in NOMAD under Help > What's New. Keep each version to a few lines: what a user will notice, not how it works. Add lines under Unreleased as you go; `python -m nomad.version bump <part>` dates them with CHANGELOG.md.

## [Unreleased]

## [2.25.3] - 2026-12-26

- **Changed:** Send to All now starts on Sessions on screen, so commands only reach the sessions you can see unless you pick All connected sessions.
- **Fixed:** In the Send to All box, ? now shows each device's help and Tab completes the word, without sending Enter. The box picks up the completed line so you can keep typing.

## [2.25.2] - 2026-12-26

- **Fixed:** Pressing Enter in an EVE-NG console tab no longer sends two Enters.

## [2.25.1] - 2026-12-25

- **Changed:** With NOMAD open, a console clicked in EVE-NG now opens its tab straight away. Before, it waited a few seconds while NOMAD's exe unpacked.

## [2.25.0] - 2026-12-25

- **Added:** EVE-NG consoles can open as NOMAD tabs in place of PuTTY. Tick **Tools** > **Open Telnet Links in NOMAD (EVE-NG Consoles)**, pick Native console in EVE-NG, and click a node. The first time, Windows asks which app to use: pick NOMAD and Always. Each tab takes the device's name from its prompt. Untick it to go back to PuTTY.

## [2.24.4] - 2026-12-23

- **Fixed:** SSH logins to devices that take more than 30 seconds to check the password (TACACS+ or RADIUS slow or down) no longer fail. NOMAD now waits up to 2 minutes, like PuTTY does.

## [2.24.3] - 2026-12-23

- **Fixed:** On a second monitor with different Windows scaling, right-click menus on the Network Map now open at the pointer instead of away from it.

## [2.24.2] - 2026-12-23

- **Fixed:** The Hardware tab no longer warns about a temperature that's well under its limit (a switch at 38 °C warning "at or under 105 °C"). NOMAD now goes by the device's own verdict on each threshold, and puts right limits a device gives the wrong way round.

## [2.24.1] - 2026-12-22

- **Changed:** A VLAN's gateway is now only the one IPAM records for a subnet the VLAN carries (on the VLANs page), never an address on an interface named Vlan301 or similar. A VLAN with none recorded has no gateway, and Carry VLAN no longer says anything about one. The map's VLANs tab shows the recorded Gateway and the VLAN Interfaces separately.
- **Changed:** When Carry VLAN finds no way, it now names what's in the way on the nearest one: access ports in another VLAN, routers or firewalls in the middle, or no link at all.
- **Fixed:** Carry VLAN's Plan no longer says "No way" every time because of an old reading of a switch further along: when the map shows no way, Plan reads the switches on the nearest way and plans again.
- **Fixed:** On high-resolution and scaled screens, the terminal cursor no longer drifts away from the text you type, and clicks and selections land on the right characters.

## [2.24.0] - 2026-12-17

- **Added:** Login commands: NOMAD can type commands such as terminal monitor into terminal sessions each time they connect or reconnect, once the device shows its prompt. Set the default in View > Terminal Login Commands..., or give a session its own (or none) when editing it.
- **Added:** Quick connect has a **Connect** button. With **Serial** picked, it also has line settings (such as 8N1), picks a console cable as soon as it's plugged in, and switches to the tab if the port is already open. When the session list is hidden, use **Sessions** > **Serial Console...**.
- **Fixed:** The terminal session editor fits on the screen: its settings scroll, and Save and Cancel are always in view.

## [2.23.5] - 2026-12-15

- **Added:** Select All in terminal sessions: press Ctrl+Shift+A, or right-click the session's tab and choose Select All. Everything in the scrollback is selected and copied to the clipboard.

## [2.23.4] - 2026-12-15

- **Fixed:** Updating a service (most often the Flow Collector) no longer fails because NOMAD.exe in Program Files is "used by another process". NOMAD now waits for the stopped services to finish exiting before it replaces the exe.

## [2.23.3] - 2026-12-14

- **Fixed:** Restarting the tribe server clears a hung one. A second copy can no longer listen on the same port and leave laptops seeing the tribe server as offline.

## [2.23.2] - 2026-12-14

- **Changed:** In **Monitor from a Router**, a device leaves the top list once its probe is on the router, and the list is emptied when the window closes.

## [2.23.1] - 2026-12-10

- **Added:** **Edit Selected** on the IP Addresses page can now change the name of every selected address, as well as the status, description and a detail.

## [2.23.0] - 2026-12-10

- **Added:** ACLs, prefix lists and route maps in the ACLs & Route Maps Library can be changed there. **Edit...** opens one to rename it and add, change, delete or reorder its rules or entries. **Duplicate...** makes a copy under a new name and opens it for changes before it's saved.
- **Added:** one computer can be in more than one tribe. Each tribe keeps its own maps, IPAM networks, VLANs, assets and configs, and NOMAD uses one tribe at a time. Join another with **Connect to Another Tribe...** in **Tools** > **Tribe Management...**, then switch with **Tools** > **Switch Tribe** or the **Tribe:** button in the status line. Changes made offline in one tribe wait until you switch back to it.
- **Added:** a map kept as a file from one tribe remembers where it came from, and NOMAD warns you before sharing it with a different tribe.
- **Fixed:** with Monitor ticked on a tribe map, the devices no longer all say "Not checked since..." while the tribe server can't be reached. The map shows this computer's own checks until the Map Watcher's are current again.
- **Fixed:** the Setup Guide no longer opens behind NOMAD's splash screen the first time NOMAD starts.
- **Fixed:** importing a NOMAD backup no longer fails with "Invalid text scale" when the text size had been changed on the computer it came from. Backups you already have import as they are.
- **Fixed:** after disconnecting from the tribe, the Editor stops using the tribe's config archive straight away instead of after a restart.

## [2.22.1] - 2026-12-09

- **Added:** the Editor has **Find...** and **Replace...** buttons beside Save As. Before, the find and replace bar opened only with Ctrl+F and Ctrl+H.

## [2.22.0] - 2026-12-08

- **Added:** on the Network Map and the dashboard's map, a full mesh (four or more devices each linked to every other) is drawn as a hub with a spoke to each device, instead of a line between every two. Select a device or hover its spoke to see its links, or double-click the hub to see them all. A mesh with a link or two missing gets an amber hub that says which. Untick **Show Full Meshes as Hubs** in the Re-arrange menu to draw every line.
- **Added:** the Ansible Inventory page's device table has a filter button on each column, as other pages do. Filter by kind, model, Ansible OS, location or folder, then click **All Shown** to tick just those devices.
- **Added:** loading visuals. When something takes more than a moment, the table or graph being read is dimmed with a spinner that says what NOMAD is doing, or a spinner turns at the start of the page's status line. The NetFlow page shows it while it adds up the flows, and so do Traffic Graphs, Syslog search, Connections, Neighbors, DNS Lookup, the Hardware tab, the Editor and the SSH pages (ACLs & Route Maps, VPNs and Port Mirroring).
- **Added:** a Setup Guide for new users. The first time NOMAD starts on a computer with nothing set up, it walks you through setting a master password, saving your logins as credentials, importing sessions (PuTTY, SecureCRT, Ansible, a shared file or a NOMAD backup), connecting to your tribe, and choosing the text size. Every step is optional. Open it again any time from **Help** > **Setup Guide...**
- **Changed:** the Map Watcher service can be installed before there are any maps. With **Take up new maps by themselves** ticked, it watches new tribe maps as they're shared and monitors maps made on this computer (given to it while NOMAD runs as administrator).
- **Changed:** tool search (Ctrl+K) ranks the best match first and highlights it for Enter. Words can be typed in any order, small typos still find the tool, and every tool can be found by what it does. Use the Up and Down arrow keys to choose another result.
- **Changed:** the tool search box is emptied when the drawer closes, so the next Ctrl+K shows the full list.

## [2.21.2] - 2026-12-08

- **Fixed:** the NetFlow page no longer says it isn't collecting while the Flow Collector service is running, and its tables show much faster with every interface chosen.

## [2.21.1] - 2026-12-08

- **Fixed:** in the terminal, Claude Code and other programs that set the keyboard mode no longer make all the text underlined.
- **Fixed:** on the Network Map, devices next to a switch's open hosts can be clicked again, and so can the background to drag the map.
- **Changed:** a switch's hosts float over the map, beside or under the switch where they don't cover anything, and opening them never makes building boxes overlap. **Re-arrange** keeps them open and leaves room for them.
- **Changed:** the README and guides are brought up to date, with every screenshot retaken and new ones of the Hardware tab and the Editor's Compare.
- **Changed:** the README and guides use plainer headings, such as **Functions** and **Supported Devices**, and the Network Map guide's Overlays table is shown whole again.
- **Changed:** Carry VLAN's **Send** menu item for SSH is now named **Send Directly over SSH (No Terminal Window)**.

## [2.21.0] - 2026-12-06

- **New:** a **Hardware** tab on the Network Map shows each switch's, router's and firewall's CPU, memory, temperatures, fans and power supplies, in amber or red when something's wrong, with graphs over time. It's read while Monitor is on, or with **Read Now**.
- **New:** the Hardware tab lists each device's transceivers too: receive and transmit light, temperature, voltage and bias, judged by the device's own limits. Click a port to graph its light over time.
- **New:** the **Hardware Health** overlay colors the map by each device's hardware, and hardware changes (a fan failing, CPU too high) go in the Monitor log.
- **New:** the Map Watcher reads the hardware too, and the NOMAD Dashboard has a **Hardware** page with the same table, graphs and changes. The history needs the tribe server updated to this version.
- **New:** the Network Map shows err-disabled ports: a red tag on the switch, the link on the port red and dashed, and its port box red. **Overlay** > **Show Err-disabled Ports** turns these off, and the **Err-disabled Ports** overlay colors the map by them.
- **New:** an **Err-disabled** tab lists every err-disabled port on the map with its cause, since when, and what was plugged in there.
- **New:** right-click an err-disabled port (or its link or switch) > **Recover Port...** to bring it back over SSH. NOMAD looks again 15 seconds later and says whether it stayed up.
- **New:** switches whose SNMP can't say which ports are err-disabled can be checked over SSH, and the Map Watcher marks them from syslog.
- **New:** the NOMAD Dashboard has an **Err-disabled** page and count, and shows the same marks on its map.
- **New:** the **Editor** writes fix commands for Palo Alto firewalls (set, delete and move) and can send them, with **Commit afterwards** as a choice. A refused line or failed commit is reverted.
- **New:** Palo Alto set commands are colored, and each rule, object and section folds away.
- **New:** Cisco FTD is recognized. Its configuration can be pulled, archived, backed up and compared. Fixes are made in FMC or FDM, so NOMAD doesn't send to it.
- **Changed:** ASA backups now keep the real keys (`more system:running-config`), and ASA fix commands put new access-list rules at their place in the list.

## [2.20.0] - 2026-12-04

- **New:** every list on the **Editor**'s side tabs can be sorted by clicking a column's header and filtered with the funnel in it.
- **New:** right-click a change on the Editor's **Changes** tab to pull the device's config again and see what's changed since that change, or the change and everything since.
- **Changed:** on the dashboard's **Trends** page, choose a device and then one of its ports, as on NOMAD's Traffic Graphs page, instead of picking from one long list. On the **Traffic** page, click a port to see its graph.

## [2.19.4] - 2026-12-04

- **New:** **Carry VLAN** shows each edge port's description beside its VLANs. **Plan** reads them again, and an older map shows them once its switches are read again.
- **Fixed:** a **Carry VLAN** plan on a tribe map no longer disappears a few minutes after you click **Plan**, and closing Carry VLAN takes its highlights off the map for good.
- **Changed:** the Network Map's **Overlay** menu, and the dashboard map's Overlay list, now offer every VLAN, VRF and subnet, not just the first 60. A long list gets a search box and a scroll bar.

## [2.19.3] - 2026-12-03

- **Fixed:** long output in a terminal (Claude Code, for one) no longer loses its beginning: you can scroll back to it.
- **Fixed:** the mouse wheel scrolls full-screen programs such as Claude Code, less and tmux. Hold **Shift** to scroll NOMAD's own scrollback.

## [2.19.2] - 2026-12-02

- **Fixed:** Zooming the Network Map with **Snap to Grid** on no longer lags, and the grid's dots stay sharp at every zoom.
- **Changed:** Freeze reports in nomad.log now say whether Python's memory clean-up caused the freeze, to help find the cause of short freezes on the Network Map.

## [2.19.1] - 2026-12-02

- **Fixed:** Clicking **Alignment Guides** on Snap's arrow showed an error instead of turning the guides off.

## [2.19.0] - 2026-12-02

- **New:** **Snap** on the Network Map. As you drag a device or a group, pink guides show when it lines up with what's around it, or is spaced like its neighbors, and it snaps into place. Turn on **Snap to Grid** (Ctrl+G) from Snap's arrow to put devices on a grid, or use **Snap Selected to Grid** to tidy the ones already placed. Hold **Alt** while dragging to place something freely, or set **Guide Strength** to Gentle or Strong from Snap's arrow.
- **New:** the arrow keys move the devices selected on the map one grid step, or one step at a time with Shift.

## [2.18.1] - 2026-12-01

- **Fixed:** a device added to the map from **IP Addresses** (or any page's **Add Device to Map**) now goes just under the map, not far off below it.

## [2.18.0] - 2026-12-01

- **New:** on **IP Addresses**, right-click an address the map has but IPAM doesn't and choose **Record from Map**. It's recorded with the map's name for it, and a device's kind and model as its description. Double-click it instead to check the details first.
- **New:** **Record in IPAM** also lists the subnets on the map that IPAM doesn't have, with a name, gateway and VLAN filled in. They're added first, and their addresses are listed with the others. A subnet's right-click on the logical view has **Add Subnet to IPAM...** too.
- **New:** the **Record in IPAM** button shows how many device addresses and subnets IPAM is missing, and the **Not in IPAM** overlay shows which devices they're on.
- **New:** after watching finds new devices, hosts or subnets IPAM doesn't have, click **Review in IPAM** on the Watch panel to record them.
- **Changed:** **Record in IPAM** lists the network devices' addresses. Tick **Include hosts the switches see** to add the hosts too. Each device's address gets its kind and model as a description, which you can change before recording.
- **Fixed:** right-clicking one of several selected devices on the map and choosing to record them in IPAM recorded only that one. It now records all of them, and the menu item is there while a crawl is running too.

## [2.17.0] - 2026-12-01

- **New:** SNMP credentials can be kept to chosen maps. In **SNMP Credentials...**, the **Use on** column sets each community string or SNMPv3 user to **All maps**, **All maps + tribe maps**, **This map**, or the maps you choose. Your current credentials start as **All maps**, so nothing changes until you set some apart.
- **New:** each map keeps its own scope, timeout, community string version and per-subnet credentials. A new map starts with the last ones you used.
- **Changed:** opening a map fills in the address it was mapped from, so **Start** maps the same network again.
- **Changed:** when two people change a tribe map's credentials at the same time, both changes are kept, even if one of them was offline.
- **Fixed:** opening a tribe map no longer adds its credentials to the maps on your own computer.

## [2.16.1] - 2026-11-30

- **Fixed:** in a Network Map PDF, the names, addresses and status lines on the devices ran over each other and couldn't be read. The SVG export drew them too small.

## [2.16.0] - 2026-11-30

- **New:** the NOMAD Dashboard's map has the Network Map's overlays. Choose one from **Overlay...** over the map: Single Points of Failure, Trunk and Port Problems, Link Speed, Utilization and Errors, Software Targets, VPN Tunnels, Wireless, Make and Model, Highlight VLAN, a VRF, a subnet, or Color By. Spanning Tree stays in NOMAD.
- **New:** on the dashboard's map, click a device or a link and choose **What If It Fails?** to see what would be cut off.
- **New:** save a Network Map view as a PDF with **Export** > **Page (PDF)...**, or on white for printing with **Page for Printing (PDF)...**. The overlay or VLAN showing goes on the page with its key.
- **New:** right-click the Devices, Links, Hosts or VLANs table and choose **Export to CSV...** to save the rows it's showing. The Export menu can now save the VLANs tab's tables as CSV too.
- **Changed:** in **Import Sessions from Ansible**, the tree on the left now shows the sessions in their folders. Tick the ones to import, drag sessions and folders to arrange them, and right-click a folder to rename or remove it. NOMAD remembers the arrangement, so importing the same inventory again puts everything back where you put it.

## [2.15.2] - 2026-11-30

- **Fixed:** the Syslog Collector service sometimes failed to start while the Map Watcher was running, because the Map Watcher had taken UDP 514. The Map Watcher now leaves the port to the Collector whenever it's installed, even while it's stopped.

## [2.15.1] - 2026-11-30

- **Fixed:** on some PCs, opening a window or dialog logged an "Unhandled error" ("int too long to convert") and that window kept the light title bar.

## [2.15.0] - 2026-11-30

- **New:** turn an Ansible inventory into saved sessions with **File** > **Import Sessions from Ansible...**. Each host gets a session in its groups' folders, and you pick the protocol and credential. Import it again later to bring the sessions up to date.
- **New:** the Network Map's **Overlay** > **Make and Model** colors each device by its maker and shows its make and model on its box.
- **Changed:** **Color By** gives every value its own look in the key, using stripes and other patterns once the colors run out. Before, everything past nine values was gray and lumped into "others".

## [2.14.2] - 2026-11-30

- **Changed:** on the Network Map's **Link Speed and Status** overlay, 10 Mb/s links are now pink, so they stand out from 100 Mb/s links (orange).
- **Changed:** the Link Speed key over the map now lists every speed color, even ones no link on your map uses.
- **Fixed:** you can change which words the terminal highlights from the Terminal page: right-click a session's tab > **Keyword Highlighting...** (this works in popped-out session windows too).
- **Fixed:** the Network Map's **Overlay** menu no longer takes a few seconds to open on maps with trunk links.

## [2.14.1] - 2026-11-28

- **Security:** when you open a NOMAD export in Excel, a device or PC name that starts with `=` (or `+`, `-` or `@`) is now shown as text. Before, Excel could treat it as a formula and run it.
- **Security:** someone guessing passwords on the NOMAD Dashboard can no longer keep your login locked out. A login that's being guessed at from many computers is locked for 5 minutes, but the computers it signed in from in the last 30 days can still sign in.
- **Security:** the Syslog Collector service limits how many senders it counts and how many TCP connections it keeps open, so a flood of fake messages can't use up its memory. Every message is still kept.

## [2.14.0] - 2026-11-28

- **New:** unlock your saved passwords with a YubiKey or another FIDO2 security key instead of typing the master password. Add one in **Tools** > **Saved Password Protection...** > **Add Security Key...**, then click **Use Security Key** when NOMAD asks for the master password. You touch the key and enter its PIN. The master password still works too, so keep it as a backup.

## [2.13.0] - 2026-11-25

- **New:** share saved sessions with other people without your logins. Use **File** > **Export Sessions to Share...** (or right-click sessions or a folder). The file has no passwords, keys or user names.
- **New:** **File** > **Import Shared Sessions...** lets you pick one saved credential for all the sessions, then change any that log in differently. Sessions you already have can be skipped, updated, or kept both.

## [2.12.3] - 2026-11-25

- **Fixed:** on a tribe map, right-click > **Add Device Here** sometimes didn't add the device, so you had to add it again. It's added the first time now.

## [2.12.2] - 2026-11-25

- **Fixed:** after uninstalling the Tribe Server from a computer, NOMAD on that computer (run as administrator) no longer tries to reach a tribe server at 127.0.0.1. It uses the tribe key file you connected with.

## [2.12.1] - 2026-11-25

- **New:** the review log shows who made each change, in a **Changed by** column beside the reviewer. This is in NOMAD's **Review Log** and on the NOMAD Dashboard's Reviews page. Update the NOMAD Dashboard service to get it there.
- **New:** when you review a config change in the Editor, an arrow in the margin points at the block you're reviewing, on both sides, with a bar beside the rest of its lines. The review bar also gives the block's line numbers.
- **New:** the NOMAD Dashboard has a **What's New** page with these same notes, and marks the version it runs. Update the NOMAD Dashboard service to get it.

## [2.12.0] - 2026-11-25

- **New:** a **Web server** kind of device on the Network Map. NOMAD checks it by opening a connection to port 443 instead of pinging it, so a web server that drops ping still shows as up, with its response time. A refused port counts as down.
- **New:** **Check with** in Add / Edit Device sets how any device is monitored: ping, a TCP port (such as 3389 for RDP), or a web address. A web address that answers with a server error (HTTP 5xx) shows as up with a warning: an amber dot and "Warning: HTTP 503".
- **New:** **Monitor from a Router** puts a TCP connect probe on the router for a web server, so one this computer can't reach can be checked from a router too.
- **New:** the **Latency** page can time a host that drops ping: enter host:443 or an https:// address.
- Update the Map Watcher and NOMAD Dashboard services to check web servers the same way.

## [2.11.3] - 2026-11-25

- **Fixed:** a device you set up with **Monitor from a Router** no longer shows as Down a few minutes later while its IP SLA is fine. The Map Watcher now finds the new probe within about a minute. Update the Map Watcher service to get it.

## [2.11.2] - 2026-11-24

- **Fixed:** on the NOMAD Dashboard, dropdowns such as **Port** and **Subnet** on the Trends page no longer close by themselves when the page updates. Update the NOMAD Dashboard service to get it.

## [2.11.1] - 2026-11-24

- **Changed:** **Send to Device...** in the Editor no longer asks which device when it can tell. Fix commands, an archived copy and a Compare side go to the device they came from, and any other tab goes to the device its `hostname` line names. Click **Change...** to pick another device from the same list as **Pull Config...**, saved SSH sessions included.

- **New:** the Editor's **Changes** tab shows each change's **Reason**: why it was approved, or why it was raised and how it was closed. Hover over it to see the block notes. **Reviews** > **Review Log...** lists every review with its reason and notes. Filter it, and double-click one to open the change.

- **Fixed:** in the Editor's Compare, the colored marks beside the scroll bar now line up with it. Before, each mark sat a little above where its change was. A box beside the scroll bar shows the part on the screen.
- **Changed:** **Prev** and **Next** in Compare now show a change a third of the way down the screen, so you can see the lines before it.

## [2.11.0] - 2026-11-24

- **New:** reviewing a config change in the Editor now means going through it. Opening a change no longer marks it reviewed. Double-click a change on the **Changes** tab, then mark each block **Expected** (Space) or **Unexpected** (U) while it's on the screen. Blocks that touch sensitive lines, such as users, SNMP communities or the VTY lines, need a note. **Finish Review...** asks for a reason and approves the change, or raises it if something was unexpected. A raised change stays flagged until someone closes it as Explained or Reverted.
- **New:** when NOMAD itself sent the lines, the review says who sent them and from which page. Reviews of your own changes, and very quick reviews, are labeled in the review log. **Reviews** > **Export Review Log...** saves the log as a workbook.
- **New:** the NOMAD Dashboard has a **Reviews** page showing each config change, how it was reviewed, and the review log. Update the tribe server and the NOMAD Dashboard service to get it.
- **Changed:** **Mark All Reviewed** is gone. If your team needs to clear changes after a planned maintenance window, turn on **Acknowledge Without Review** in **Reviews** > **Review Settings...**. Those changes are kept as Acknowledged, not as reviewed. Changes marked reviewed before this version show as **Seen**.

## [2.10.4] - 2026-11-23

- **Changed:** the NOMAD Dashboard's **Devices** page shows **Site**, **Building** and **Room** in separate columns, so you can filter or sort by each one. The Devices CSV has them as separate columns too. Update the NOMAD Dashboard service to get it.

## [2.10.3] - 2026-11-23

- **New:** config backups now work for Palo Alto firewalls. NOMAD keeps their configuration as set commands, one setting per line, so the Editor's Compare shows exactly what changed. Before, the backup failed right after logging in. Restart the Map Watcher service to have it back up Palo Altos too.
- **Fixed:** when a backup can't use a saved session's password because it was saved on another computer or by another Windows account, it now says so and names the session. Before, it said it had no password. Open the session on this computer and type the password again.
- **Fixed:** one saved password that can't be read on this computer no longer stops the Map Watcher service getting the other backup logins. The Editor's **Backups** tab names the ones it couldn't copy.

## [2.10.2] - 2026-11-22

- **New:** every count at the top of the NOMAD Dashboard's Overview can now be clicked, as **Hosts seen** could. **Down**, **Up**, **Checking / can't check** and **Not monitored** open the Devices page showing just those devices. **Syslog errors** opens the new Syslog page, and **NetFlow** opens the Traffic page at its NetFlow top talkers. Update the NOMAD Dashboard service to get it.
- **New:** the NOMAD Dashboard has a **Syslog** page. It shows how many messages each device sent in the last day, as the Events page did, and you can choose to show only the devices that sent an error or a warning.

## [2.10.1] - 2026-11-22

- **Changed:** the Map Watcher now sweeps the maps' subnets every hour by default, so the NOMAD Dashboard's **Hosts seen** count no longer drops between sweeps. If you already set a sweep interval, it is kept. Change it under the Map Watcher's monitoring settings.

## [2.10.0] - 2026-11-22

- **New:** right-click devices in the Editor's **Archive** list that are no longer on a map for **Merge Into...**, which moves their saved configurations to another device, or **Forget...**, which removes them. Update the tribe server to use these on a tribe.
- **New:** every table on the NOMAD Dashboard can be filtered the same way as NOMAD's tables. Click the funnel in a column's header (or right-click the header) to pick which values to show, or to sort. Update the NOMAD Dashboard service to get it.
- **Changed:** the dashboard's kiosk mode can stay on one page, such as the map: list just that page (`#kiosk?pages=map`) or add `every=0`. A device you click on the map stays selected.
- **Changed:** when a device's management address changes on the map (a DHCP address, or a move to a loopback), the config archive keeps one entry for it instead of one per address. Entries already left behind for an old address are folded in too. An old entry that stayed in the Archive list after the tribe server folded it in now goes away too.
- **Changed:** **Pull Config** no longer lists a device's old address, and the Archive list shows the address when two entries have the same name.
- **Changed:** on the **Traffic Graphs** page, what's read live for a port is kept on this computer, so it's still there after you leave the page and come back. A port that isn't at the end of a link is only read while the page shows it: tick **Keep Its History** to keep it all the time.
- **Changed:** **Update Now** on the service banner opens a window showing each service as it's updated, and says whether any failed and why.
- **Changed:** the NOMAD Dashboard's Overview no longer stretches short panels such as **Down now** and **Maps** to match the panel beside them. Each panel is only as tall as it needs to be. Update the NOMAD Dashboard service to get it.
- **Fixed:** the service banner's **Services & Firewall...** button showed its name without the **&**.
- **Fixed:** the Syslog page no longer fills with copies of the Syslog Collector's messages every 30 seconds, and the Map Watcher no longer re-checks the devices those old messages named. Update the Syslog Collector and Map Watcher services to get the fix there too.
- **Fixed:** the NOMAD Dashboard's host counts now agree. The Overview shows the hosts seen in the last hour, the same number as the Hosts page, and a subnet's trend ends on it. The Overview also lists the hosts in each subnet on each map.
- **Fixed:** the dashboard counted every address a sweep pinged as a host, because NetFlow saw the pings. Now an address from NetFlow only counts if it sent something. Hand-added hosts and the network devices' own addresses no longer count as hosts either. Update the NOMAD Dashboard and Flow Collector services to get the fix.
- **Fixed:** NOMAD no longer freezes for about 20 seconds at a time once the Syslog page holds 20,000 messages. It happened whichever page you were on.
- **Fixed:** with **Monitor** on and the Map Watcher service monitoring the map, a device that went down no longer stays green for a minute or two. The map shows it down as soon as this computer sees it, until the Map Watcher catches up.
- **Fixed:** a device's uptime no longer drops to 0% as soon as it goes down. The time it was up before is counted again, including in what's already been recorded. Update the Map Watcher service to fix the uptime on the dashboard too.

## [2.9.0] - 2026-11-22

- **New:** the **Traffic Graphs** page graphs the traffic on any port of a switch, router or firewall on the Network Map over the last 6 hours to a year, from SNMP. No NetFlow needed. It shows the Map Watcher's readings, the same as the NOMAD Dashboard, and this computer's own while **Monitor** is on. Right-click a device, link or port > **Graph Traffic**, or click **Graph** beside a link in the details pane. Update the tribe server to see the Watcher's readings on other computers.
- **New:** **Keep Its History** on the Traffic Graphs page, or **Tools > Ports to Graph...**, keeps any port's traffic, not just the ports at the ends of links.
- **New:** the NetFlow page's graph shows the interface's SNMP rate over the whole time chosen, not just since the page opened.
- **New:** on the dashboard's map, a device's details have a **Graph** link beside each port the Map Watcher reads.
- **New:** each gauge on the Latency page has an **x** in its corner that stops monitoring that target, the same as unticking its **On** box.
- **Changed:** how backups log in is now set in one place, the Editor's **Backups** tab. The Map Watcher service on this computer gets the same logins as soon as you change them, including each device's saved SSH session login, so a device with a saved session backs up from the service too. The Map Watcher's window shows what it uses and links to the Backups tab. The enable password is now remembered.
- **Changed:** **Device Logins** shows which login each device uses: its own, its saved session, or the usual one.
- **Changed:** **Update Now** on the service banner updates the services that need it, keeping their settings. No service's window opens. Services & Firewall also has an **Update** button.
- **Fixed:** **Monitor Latency** from a map device's right-click menu now names the target after the device instead of its address.
- **Fixed:** on the Latency page, **Add / Update** with a new name for an address that's already a target now renames that target instead of adding a second one. A new address for a name still updates that target's address.
- **Fixed:** the service banner no longer lists services that are already up to date.
- **Fixed:** when a backup or another login with no one to ask is turned down because the saved password is wrong for that device, NOMAD now says the password was refused instead of saying it has no password.

## [2.8.0] - 2026-11-21

- **New:** the **NOMAD Dashboard**, a read-only web site of the network's state for people without NOMAD. Install it with **Tools > NOMAD Dashboard Service...** on the computer with the Map Watcher and the collectors, and give each person a login. It shows devices up and down, events, traffic, VPNs, IPAM, hosts per subnet, the tribe maps and trends, updates itself, and has a kiosk mode for wall screens. It uses NOMAD's colors. Its map shows each device's uptime, and clicking one shows the same details as NOMAD's map. The map can hide the details or go full screen. See the NOMAD Dashboard guide.
- **New:** the Map Watcher can monitor its maps for the dashboard (ping, IP SLA, link traffic and tunnels) and sweep their IPAM subnets on a schedule. Tick **Monitor the watched maps** in its window.
- **New:** **Save Viewer Key File...** in **Tools > Tribe Management** saves a key that can only read the tribe, for the dashboard. Update the tribe server first.
- **New:** the Network Map's Monitor remembers. Each device's box shows how long it has been up or down and its uptime over the last 24 hours, and the details pane shows its uptime over 24 hours, 7 days and 30 days. Closing NOMAD no longer resets anything, and the time it was closed doesn't count against the uptime.
- **New:** on a map the Map Watcher monitors, NOMAD shows the Watcher's statuses and uptime, the same as the NOMAD Dashboard, even with Monitor off. It works for anyone on the Watcher's computer, administrator or not, and through the tribe on other computers. Update the tribe server for that.
- **New:** the Map Watcher can monitor maps that aren't shared with the tribe. Add them in its window under **Maps on This Computer**.
- **Fixed:** the dashboard's "Up for" times no longer start over when the Map Watcher restarts, and time the Watcher wasn't running doesn't count against a device's uptime.
- **Fixed:** NOMAD and the dashboard now show the same up and down times and uptime for the same device. Both say how long the same way too, for example "1 d 6 h".
- **New:** if the Map Watcher stops, NOMAD and the dashboard both keep showing what it last knew, grayed, with "Not checked since 14:02".
- **New:** each device can have its own login for scheduled backups: **Device Logins...** on the Editor's **Backups** tab, or in the Map Watcher's window. Both use the same choices.
- **Fixed:** the Map Watcher's window remembers the backups' login, so updating the service no longer asks for it again.
- **Fixed:** **Run scheduled config backups on this computer** stays ticked when NOMAD starts with the master password locked. Backups start as soon as you unlock it.
- **New:** a banner tells you when a NOMAD service on this computer needs updating. **Tools > Services & Firewall** shows each service's version, and **Install or Update Ticked** updates them.
- **New:** untick **Show Details** on the Network Map's bar to hide the details pane and give the map the whole width.
- **New:** right-click a switch or router on a tribe map > **Tools > Graph on Dashboard...** to graph more of its ports on the dashboard.

## [2.7.1] - 2026-11-20

- **Fixed:** NetFlow Config sent over SSH sets up only the interfaces you typed. Before, the **every interface with an IPv4 address** box (ticked by default) won, and a router's own PIM tunnel could refuse the setup. The box now applies only when no interfaces are typed, it skips interfaces the router made for itself, and it's in the **Over SSH** box under **Routers**, where you can see it.
- **Fixed:** **Prev** and **Next** in the Editor's Compare keep the left and right sides lined up. Before, only the left side moved to the change. Clicking the change strip on the right edge is fixed too.

## [2.7.0] - 2026-11-20

- **New:** install **Tools > Syslog Collector Service...** to keep every syslog message all the time (90 days by default), for everyone using NOMAD on the computer. The Syslog page then shows the service's messages, and **Search Kept** searches everything it kept.
- **New:** **Tools > Services & Firewall...** shows every NOMAD service and Windows Firewall rule in one place. Install, start, stop or remove the services together or one at a time, and open, fix or remove NOMAD's firewall rules. It also warns when Windows Firewall would ignore them.
- **Changed:** the Map Watcher reads syslog from the Syslog Collector service when both run on the same computer, so they don't fight over UDP 514.

## [2.6.0] - 2026-11-19

- **New:** the **NetFlow** page shows who and what is using each router interface: top talkers, destinations, applications and conversations from the flows Cisco routers send, with the interface's live rate from SNMP and its totals in and out for the time you choose. The tables filter and sort like the map's tables. **Find Flows** lists every flow to or from an address.
- **New:** collect flows with **Collect Here**, or install **Tools > Flow Collector Service...** so a server shared over Remote Desktop collects for everyone using NOMAD on it.
- **New:** the **NetFlow Config** page builds the router configuration that sends flows to NOMAD, and sets it up over SSH on several routers at once.
- **New:** right-click a link, port or router on the map for its top talkers.

## [2.5.0] - 2026-11-19

- **New:** exports show a progress bar with **Cancel**: IPAM's CSV and workbook exports, Assets, VLANs, MAC Finder, SNMP and Sweep results, the Network Map's CSV exports, and VPN **Every Router to a Folder**. A cancelled export leaves no half-written file behind.
- **New:** with **Serial** picked for quick connect on the Terminal page, pick a COM port and a speed from lists instead of typing COM3. A cable plugged in later shows up the next time you open the list.
- **Changed:** ticking **Run scheduled config backups on this computer** in the Editor asks for the master password if it's locked, instead of showing an error. If NOMAD starts with backups on and the master password locked, click **Unlock and Start Backups...** on the Backups tab.
- **Fixed:** the Editor logs in with a device's saved SSH session without asking for a user name and password first. If the session has no saved password, it asks for that password once. You can also type a saved session's name in **Pull**.

## [2.4.4] - 2026-11-19

- **Fixed:** in IPAM, **Export All Networks to Workbook** names each page after its network again, so "XXXX Network Template" no longer comes out as "Network Template".

## [2.4.3] - 2026-11-19

- **Fixed:** the Sweep page now shows **Proxy ARP from** a router or firewall for addresses where only it answered ARP. They aren't offered for recording in IPAM. If IPAM records one as used, it's listed under **Recorded but Silent**.

## [2.4.2] - 2026-11-19

- **Fixed:** IP Addresses no longer shows empty addresses as answered when a router or firewall answered ARP for them (proxy ARP). Last Seen now says **No answer · proxy ARP from** the router or firewall. Those addresses aren't offered for recording, and their MAC column stays empty.

## [2.4.1] - 2026-11-19

- **Fixed:** on large maps, moving, adding or correcting devices no longer freezes NOMAD for seconds at a time. Subnet Placement, IP Addresses and the VLANs page are faster with large networks too.

## [2.4.0] - 2026-11-18

- **New:** you can type a host name or FQDN in most places that only took an IP address, such as Routing Table gateways, SNMP Config, Port Mirroring, VPN far ends, probe targets, the ACL Packet Tester, capture filters and map devices. NOMAD looks the name up in DNS, then on the map, in IPAM and in saved sessions, and shows the address it found. Configurations always get the address.
- **New:** right-click a host shown by name to **Show in IPAM**, **Show on Map**, add it to the map or copy its IP address.
- **New:** if NOMAD stops answering for 2 seconds or more, it writes a freeze report to the log (Tools > View Log...). If NOMAD freezes for you, send the log with your report. The report says what NOMAD was doing at the time. It never includes anything you typed.
- **Fixed:** closing NOMAD no longer freezes for many seconds while background work stops, such as tribe syncs, SSH sessions, map checks and the monitor.

## [2.3.0] - 2026-11-18

- **New:** the **Editor** page (under Utilities) is a Notepad++-style editor for configurations, with tabs, regular expression find and replace, and Cisco coloring and folding.
- **New:** **Compare** shows two configurations side by side, in plain text, without noise (timestamps, byte counts) or by section, and copies changes across with the margin arrows. **Fix Commands** writes the Cisco commands that make one like the other, and **Send to Device...** sends them.
- **New:** the config archive keeps every change to each device's configuration, shared with the tribe. New changes show on the **Changes** tab and as an amber **CFG** tag on the map until someone reviews them.
- **New:** scheduled config backups of the map's routers, switches, firewalls and WLCs, shared between the computers that run them (and the Map Watcher service). See when each device is next due and who's backing up, and back up now when you need to.
- **New:** standards: the lines every device of a kind must have, checked as each copy arrives, with the commands that fix what's missing.
- **New:** right-click a device on the map, then **Config**. **Show as Diff** on ACLs, VPNs, Carry VLAN and SNMP Config shows the device before and after.

## [2.2.0] - 2026-11-18

- **New:** on **IP Addresses**, untick **Look up names** beside **Sweep Subnet** for a faster sweep without host names. If names are slow partway through, **Skip Names** keeps what the sweep found.
- **Changed:** IKEv2 VPNs put their NAT keepalive in the VPN's own IKEv2 profile, so other tunnels on the router aren't affected.
- **Changed:** a VPN's BGP prefix list with nothing to advertise now denies at sequence 1000 instead of 5, leaving room for permits before it.

## [2.1.0] - 2026-11-17

- **New:** on **VPNs**, a DMVPN with a hub has **New spoke (template)** under Changes, even with no spokes yet. A one-sided VPN has **Far end (template)**. These are the lines to copy for that router, built from the VPN's real settings, with placeholders only for the new router's own details.
- **New:** right-click a host and choose **Tools** > **Find switch port** to find the switch and port it's plugged into. It uses the host's MAC address when NOMAD knows it, and otherwise its IP address.
- **New:** on **VPNs**, a DMVPN using BGP can name each spoke as a neighbor on the hub, with the spoke's own tunnel address and AS, instead of a listen range. Tick **Name each spoke as a BGP neighbor on the hub** under Routing Across It.
- **New:** on **VPNs**, **Export** > **Every Router to a Folder...** saves each router's lines to its own file, along with a file of the lines that undo the change.
- **Changed:** configuration NOMAD writes (VPNs, ACLs, Port Mirroring, Carry VLAN, SNMP config and more) now has `!` lines between blocks, the way a Cisco running-config does, so it's easier to read.

## [2.0.3] - 2026-11-17

- **Fixed:** in **New VPN**, changing a DMVPN router between Spoke and Hub now takes effect at once, instead of only after another router is ticked. Picking a role also ticks the router.

## [2.0.2] - 2026-11-07

- **Fixed:** after **Sweep Subnet**, IP Addresses shows the MAC a sweep found at an address IPAM has no MAC for, in gray. **Update MACs** fills these in, as well as replacing MACs that changed.

## [2.0.1] - 2026-11-06

- **Fixed:** VPNs, ACLs & Route Maps and Port Mirroring now use a password saved in a router's session after you first clicked Read, instead of saying there's no password until NOMAD is restarted. Changing **Log in with** or the enable password there now takes effect straight away too.

## [2.0.0] - 2026-11-04

- **New:** pop any tool out to a window of its own, such as the Network Map on a second screen. Click the button at the right of the tool's title, press **Ctrl+Shift+Enter**, or right-click the tool in the rail or drawer. Whatever it's doing carries on. Close its window to put it back. Terminal, SCP and RDP pop out their sessions instead, as before.

## [1.38.1] - 2026-11-03

- **Security:** SCP downloads can no longer be saved outside the folder you chose. A server's file name that Windows can't use as it is (with `\`, `:` or `..` in it, for example) is listed as Failed with the reason, and nothing is saved for it.
- **Security:** the tribe server's and Map Watcher's folders are locked to administrators from the moment they're made, and **Update Service** takes off anyone else given access. Run **Update Service** on the tribe server to apply it there. Laptops need nothing new.
- **Security:** the SCP page never runs a file from a server when you edit it. For a program, script or installer, **Edit With > Windows' Default Program** offers Notepad or a program you choose. A file too big for NOMAD's editor asks you to pick an editor if you haven't.

## [1.38.0] - 2026-11-02

- **New:** right-click a switch or router on the map > **Tools** > **Generate SNMP Config...** (or right-click the map's background) to open the SNMP Config page with the map's credentials. From a device, its Location comes from its Site / Building / Room on the map.
- **Fixed:** the SNMP Config page builds the configuration for a community string with an @ in it, with a warning about Catalyst switches, instead of refusing.

## [1.37.0] - 2026-11-01

- **New:** sharing a map with the tribe can also share its Local IP network and VLANs. Update the tribe server first (**Update Service**).
- **New:** NOMAD tells you when the tribe server is older than it needs, with the version to update to and how. A newer server is fine.
- **Fixed:** a tribe map tied to a Local network no longer leaves everyone else with a blank network. It now asks which network it belongs to.
- **Changed:** the README is shorter, with a quick start, and the detail is in easier-to-read guides in the `docs` folder, including how to share maps and IPAM details with the tribe.

## [1.36.0] - 2026-10-31

- **New:** lock Network Map icons in place: right-click > Lock Position (or Unlock Position), or a group's menu, or the Arrange menu. A small padlock shows which are locked, and nothing moves them but Undo. On a tribe map, locks are shared once the tribe server is updated.
- **New:** the Network Map reads a pfSense firewall's disk space and shows it in the device's details (used, total, percent, free). The firewall needs Host Resources ticked under Services > SNMP.
- **Fixed:** a pfSense box is mapped as a firewall, not an unknown device with a question mark.
- **Fixed:** Crawl from Here keeps the device selected and its details showing, and any open hosts stay open, rather than clearing the details pane.

## [1.35.1] - 2026-10-29

- **Fixed:** a Network Map device marked Unreachable (on a tribe map, perhaps by another computer) that Monitor Status has answering ping is checked again and shows "Pings, no SNMP", not a green box saying Unreachable.

## [1.35.0] - 2026-10-28

- **New:** links that are gone leave the map when Crawl from Here or Watch reads a device again. One the other end may still have is drawn faint until that end is read (right-click to remove it now).
- **New:** Monitor from a Router can ping from an interface you pick (Source Interface): a loopback, say, so the device's answers come back to an address it can reach.
- **New:** Traceroute tells loss that matters from a router just not answering pings (Path loss column, and the Note says where loss starts), the way pathping does.
- **New:** the Subnet Calculator's split subnets show each one's network address, wildcard mask and address count.
- **Changed:** Ctrl+W in a terminal goes to the device again (Where Is in nano); it no longer closes the session (it still does on SCP).
- **Fixed:** Traceroute's Stop works straight away; it no longer waits for slow router name lookups (DNS).
- **Fixed:** with no map open, right-click > Add Device Here shows the device on the map (it was drawn out of sight).
- **Fixed:** an Aruba access point found through a switch by its MAC and listed by its controller by name is one device on the map, not two (and no longer a serial-number conflict in Assets).
- **Fixed:** Interfaces > Apply Settings failed when a default gateway had to be removed or given a new metric, and putting the previous settings back after that failed too.

## [1.34.0] - 2026-10-27

- **New:** Aruba wireless controllers (ArubaOS 8) on the Network Map: the access points each one has (down ones in red), and its Wi-Fi clients on their APs. Overlay > Wireless shows which AP belongs to which controller.
- **New:** access points and wireless controllers are Assets too, with their serial numbers and software.
- **New:** MAC Finder finds Wi-Fi clients on their access point, asking the controller first.

## [1.33.0] - 2026-10-26

- **Fixed:** the tribe server could stop answering anyone (laptops: "actively refused") after one connection was cut off part way.
- **Fixed:** setting the tribe server up from a move file, or updating its service, on a computer where a NOMAD service was still running.

- **New:** Software targets on the Assets page: say which software each model should run, and see which devices are behind it (on the page, and on the map with Overlay > Software Targets).
- **New:** read a switch's, router's or firewall's hardware over SSH (show inventory) when its SNMP doesn't say: Assets > Read Details over SSH/WMI, or right-click it on the map > Tools > Read Hardware over SSH.
- **New:** the Map Watcher's log notes upgrades and swapped hardware (an RMA'd stack member, a power supply added, a transceiver taken out).

## [1.32.0] - 2026-10-26

- **New:** Assets (Network Management): every switch, stack member, router, firewall, access point, phone and server with its hostname, model, serial number and software version, brought in from each Network Map crawl by itself. Renames and upgrades go in its history; hardware swapped for other hardware (an RMA) is marked Replaced. Parts (modules, power supplies, fans, transceivers) too, if you want them. Shared with the tribe.
- **New:** Read Server/Phone Details asks Windows servers (WMI), Linux servers (SSH) and Cisco phones (their web page) for their serial numbers.
- **New:** assets keep MAC addresses: phones' and servers', and each switch's and stack member's base MAC. Paste any MAC into the Assets filter box, even one of a switch's ports', and it finds the hardware.
- **Better:** the Network Map shows each device's serial number, MAC and software version, and can read just the hardware again (right-click > Tools).
- **New:** Interfaces can give an adapter secondary IPs and more default gateways, each gateway with a metric.
- **Better:** Latency says what's wrong with a target that isn't an address or host name.
- **Better:** after the tribe server moves to another computer, the old one carries on in the tribe by itself.

## [1.31.1] - 2026-10-15

- **Better:** a Network Map device checked from a router says "Via R5" instead of a red "Unreachable" when it's up. Monitor from a Router is also in the Map menu now.
- **New:** IP Addresses > right-click a subnet > Add Windows Route opens the Routing Table with a route to it filled in; pick the gateway, typed or from the new ▾ list of the gateways this computer uses.
- **Better:** new routes on the Routing Table are persistent (survive a restart) unless you untick it.
- **Better:** Carry VLAN lists the switches NOMAD chose in the Through these switches table after Plan, ready to change by hand.

## [1.31.0] - 2026-10-14

- **New:** the Network Map can monitor devices this computer can't reach (behind a VRF, or with no route back) from a router that can: right-click > Tools > Monitor from a Router adds an IP SLA ping on the router, and Monitor reads its result over SNMP. Everyone monitoring the map uses the same probes.
- **New:** the Network Map shows tunnels (GRE, IPsec VTI, DMVPN) between routers, found by the crawl over SNMP: dashed lines, green up, amber not encrypted, red down. With Monitor on, they stay up to date and the Monitor log says when one goes down or comes back. Untick Show Tunnels to hide them; Overlay > VPN Tunnels shows just them.
- **New:** VPNs can build just one side: tick one router (or only spokes, or only a hub) and type the far end's address. NOMAD sends only to your router and shows the far end's lines to copy.
- **New:** VPN templates: New VPN > Template makes any kind of VPN with no routers, each side's lines with placeholders such as `<SPOKE-WAN-IP>` to fill in, and a legend saying what each one is.
- **New:** NOMAD starts about 3.5 seconds faster, shows a splash saying what it's loading as soon as it's opened, and opening it again brings the open one to the front instead of starting another.
- **New:** File > Always Start as Administrator: NOMAD asks for administrator rights as it starts, instead of starting twice. Hold Shift while it starts to start without them for once.
- **Fixed:** VPNs reads IKEv2 keys written as `pre-shared-key local` and `remote` (the word "local" was taken as part of the key, and the remote key was missed), and keeps each router's keys when you edit.
- **Fixed:** VPNs no longer treats every Tunnel1 as one VPN: tunnels are paired by their addresses and DMVPN routers by the hub they register with. Checks say where a router's settings, as read, differ from the others'.

## [1.30.0] - 2026-10-14

- **New:** VPNs builds and edits VPNs between Cisco routers: IPsec VTI, GRE over IPsec, GRE, crypto maps and DMVPN (phases 1-3, one or two hubs), with keys or certificates (it can set up a CA on one of the routers). It writes every router's side, checks the design, sends it with a revert timer and keeps it only once the VPN works from each end. Status says why a VPN is down. On the map: Build VPN Between, and a VPN Tunnels overlay.
- **New:** tools you used lately sit on the favorites rail below your favorites, like the Windows taskbar. Right-click one to pin it, or drag it up among the favorites.

## [1.29.0] - 2026-10-13

- **New:** the ACLs page is now ACLs & Route Maps: it reads, edits and tests prefix lists and route maps, puts them on BGP neighbors, redistributions, policy routing and distribute lists, and sends the changes entry by entry with the revert timer. After a change to a BGP neighbor's policy, it offers a soft clear.

## [1.28.0] - 2026-10-12

- **New:** ACLs reads, builds and edits ACLs on Cisco IOS / IOS-XE devices (IPv4 and IPv6, object groups, time ranges), finds rules that never match, tests packets against them, and checks a change won't lock you out. Changes go rule by rule with a revert timer, confirmed only once NOMAD can still log in. A library keeps ACLs to put on other devices.
- **New:** Carry VLAN sends over SSH too (Send All over SSH, Undo Sent over SSH), and numbers the route you pick on the map.
- **New:** in the Packet Capture viewer, right-click a packet > Add to Filter (or Exclude from Filter, Show Only This).

## [1.27.1] - 2026-10-11

- **Changed:** Port Mirroring works with routers as well as switches, and says so; a router's ports can be mirrored from the map too. Copies still go to a switch port (or an address).
- **Fixed:** Port Mirroring sends the right line for a service instance (source service instance N ...), and warns that some routers copy nothing from one.
- **Fixed:** a terminal whose connection closed no longer shows the device's prompt again after the note.

## [1.27.0] - 2026-10-11

- **New:** Help > What's New lists what each version added and fixed.
- **New:** TFTP: Cisco TFTP Tips shows how to make switches copy faster, with a bigger block size or SCP.
- **New:** Port Mirroring sets up SPAN, RSPAN or ERSPAN on Cisco switches in a click (from the page or the map's right-click menus), checks the ports first, and takes it away again; the switches can take it away themselves after a while.
- **New:** Packet Capture can unwrap ERSPAN sent to this PC into an ordinary capture.
- **New:** Packet Capture has a viewer: Wireshark-style filters, each packet decoded, conversations and top talkers, problems found (resends, DNS and DHCP failures, duplicate IPs, spanning tree changes and more) and Follow Stream. It opens any pcap/pcapng file too.
- **New:** Packet Capture takes SPAN copies on a wired adapter (promiscuous mode, no Npcap needed).
- **New:** Packet Capture shows packets live while capturing, with the filter, summaries and problems kept up to date.

## [1.26.0] - 2026-10-10

- **New:** MAC Finder can ask switches over SSH when SNMP isn't available, following a MAC through switches the map doesn't have. A Switches Asked tab shows each switch that was asked and how.
- **New:** quick SSH and RDP connections with no user name ask which saved credential to use.
- **Fixed:** saving files no longer fails now and then with "Access is denied" while the virus scanner is checking them. Fixed a possible cause of rare crashes from menus.

## [1.25.1] - 2026-10-10

- **New:** Network Map: Add Link opens filled in for two selected devices, and one device can be linked to all the others selected.
- **Changed:** Yes (or OK) is the default answer in yes/no questions, so Enter answers Yes.
- **Fixed:** finishing a link drawn by hand could miss the device clicked.

## [1.25.0] - 2026-10-09

- **New:** Network Map overlays: what fails if a device or link goes down, single points of failure, trunk problems, link speed, utilization, spanning tree, and color by model, software, site and more.
- **New:** move the tribe server to another computer; laptops and the Map Watcher follow it there by themselves.
- **New:** IP Addresses has an On Map column showing where the open map has each address.
- **New:** SNMP Config can build a switch's configuration from a map's saved SNMP credentials.
- **Changed:** right-click menus are shorter, with entries grouped under Connect, Tools, Show In, Layout and more. Connecting to and disconnecting from the tribe show each step, and changes not yet sent are sent before disconnecting.
- **Fixed:** Esc on the Network Map works again.

## [1.24.2] - 2026-10-08

- **New:** triple-click in a terminal selects and copies the whole line, as in PuTTY.

## [1.24.1] - 2026-10-08

- **New:** Carry VLAN draws its planned route on the map.

## [1.24.0] - 2026-10-08

- **New:** Carry VLAN: get a VLAN to a switch over the map's links, with each switch's configuration and undo, spanning tree checks, sending to sessions and verifying afterward.
- **Fixed:** lab switches and routers that don't name their model are no longer mixed up.

## [1.23.0] - 2026-10-08

- **New:** Ansible Inventory page: build a YAML or INI inventory from the map's devices and your saved SSH sessions, grouped by site, kind and OS. No passwords are written to it.

## [1.22.0] - 2026-10-07

- **New:** saved credentials: save a login once under a name and use it for any SSH or Remote Desktop session. Changing it updates every session using it.
- **Fixed:** changes to a tribe map's SNMP credentials now reach everyone in the tribe.

## [1.21.1] - 2026-10-07

- **Fixed:** Windows computers announcing themselves over LLDP are shown as hosts, not network devices.

## [1.21.0] - 2026-10-06

- **New:** MAC Finder page: find the switch and port a device is plugged into from its MAC, IP address or name, with history of where each MAC has been.
- **New:** Add Device to Map, Create Terminal Session and Create RDP Session on any address's right-click menu.
- **New:** Ctrl+S logs a terminal session and Ctrl+Shift+S saves the running config.
- **New:** a Key window explains the Network Map's colors, lines and marks.

## [1.20.0] - 2026-10-05

- **New:** Remote Desktop page with saved sessions, encrypted logins, folders and quick connect.
- **New:** Save Config and Log Session buttons on each terminal session.
- **New:** a searchable Keyboard Guide (F1) and many new shortcuts.

## [1.19.0] - 2026-10-05

- **New:** export SSH sessions to SecureCRT, with their saved passwords.
- **New:** password-protected backups of all terminal sessions, credentials and settings, to move them to another computer.
- **New:** right-click any IP address, almost anywhere, to connect to it, test it or find it in IPAM or on the map.
- **Fixed:** workbook import, map discovery and VLAN highlighting fixes.

## [1.18.0] - 2026-10-05

- **New:** a slim favorites rail and a searchable tool drawer (Ctrl+K) replace the sidebar, with an icon for every tool.
- **Changed:** tools are grouped by task.

## [1.17.0] - 2026-10-05

- **New:** move a subnet to another IPAM network.
- **New:** subnet roles (VLAN, point-to-point, loopbacks, tunnel and more), worked out from the map.
- **New:** IP Addresses, VLANs, Subnet Placement and the Network Map work as one: choosing a network on one chooses it on the others, with links between them.
- **New:** Record in IPAM adds the map's addresses that IPAM doesn't have yet.

## [1.16.0] - 2026-10-04

- **New:** VLANs page: each domain's VLANs, names and subnets, shared with the tribe, with VLANs brought in from a network map.
- **New:** Subnet Placement page: where each subnet is planned to be and where the map finds it, with checks and a guided way to move a subnet.
- **New:** the Network Map reads VLANs, VRFs and routing tables, and can highlight a VLAN.
- **Changed:** every table's columns can be resized.

## [1.15.0] - 2026-10-03

- **New:** Network Map: a compact one-row top bar, spacing settings, more arrangements, New Map, and the last map reopens when NOMAD starts.
- **Changed:** Re-arrange crosses fewer links.
- **Fixed:** a crash when closing a page while it was still working in the background.

## [1.14.0] - 2026-10-03

- **New:** SNMP Config page: build the configuration that sets a Cisco switch up for NOMAD and send it to a session.
- **New:** SNMPv3 for the Network Map, the Map Watcher service and SNMP Walk.
- **Fixed:** several Network Map fixes for duplicate devices, devices with the same name and management addresses.

## [1.13.1] - 2026-10-02

- **New:** join or leave the tribe from the Network Map page.
- **Fixed:** the tribe server itself can use tribe maps.

## [1.13.0] - 2026-10-02

- **New:** Network Map watching: new devices and hosts are found and added by themselves, and switches can report changes by syslog and traps.
- **New:** tribe maps: share a network map with the tribe, merged as people change it, offline included.
- **New:** Map Watcher Windows service watches tribe maps with nobody signed in.
- **New:** correct or delete devices the crawl found.

## [1.12.0] - 2026-10-01

- **New:** add devices and draw links by hand on the Network Map.
- **New:** sessions opened from the map, IP Addresses or Sweep use the host's saved session.
- **New:** rooms inside buildings, and Undo / Redo on the map.

## [1.11.0] - 2026-10-01

- **New:** Network Map sites and buildings, more arrangements, and align and distribute.
- **Changed:** faster crawls, and Crawl from Here adds to the open map.

## [1.10.1] - 2026-09-30

- **New:** Network Map: a Logical (L3) view, comparing with an earlier map, monitoring, hosts added by hand, column filters, and the map drawn live while it crawls.

## [1.10.0] - 2026-09-30

- **New:** Network Map page: crawl the network over SNMP from a core switch and draw its devices, links and hosts. Export to PNG, SVG, draw.io and CSV.

## [1.9.1] - 2026-09-30

- **New:** Ctrl+1 to Ctrl+9 press terminal command buttons, and buttons can be rearranged.
- **Fixed:** the Buttons bar was far too tall, and terminal text jumped when the window got shorter.

## [1.9.0] - 2026-09-29

- **New:** IP Addresses: Check Data, Compare with Workbook, Export to Workbook, Find Free Blocks, editing many at once and narrower searches.
- **New:** Interfaces can take a free address from IPAM.
- **Changed:** sweep results are kept and shared as Last Seen.

## [1.8.2] - 2026-09-29

- **Fixed:** selecting a loopback subnet on the IP Addresses page showed an error.

## [1.8.1] - 2026-09-29

- **New:** loopback subnets in IPAM.
- **Changed:** disabling an adapter asks whether to keep it disabled, and turns it back on if nobody answers.

## [1.8.0] - 2026-09-29

- **New:** Terminal: command buttons, Send to All, tiled sessions, keyword highlighting, line delay, reconnect automatically and anti-idle.
- **New:** route lookup on the Routing Table page.
- **Fixed:** adding a persistent route failed.

## [1.7.0] - 2026-09-29

- **New:** SCP: work as root (sudo) and change file owners.
- **Fixed:** selecting text in a busy terminal could fail.

## [1.6.2] - 2026-09-29

- **New:** Upload and Download buttons on the SCP page, and a choice of SFTP or SCP per session.
- **Fixed:** many SCP fixes: cancelling straight away, stalled transfers shown, slow drives no longer freeze NOMAD.

## [1.6.1] - 2026-09-28

- **New:** open SCP wherever SSH is offered.

## [1.6.0] - 2026-09-28

- **New:** SCP page: a WinSCP-style file manager with a transfer queue, resume, editing remote files and Synchronize.
- **New:** import sessions from SecureCRT, drag sessions into folders, and Recent connections.

## [1.5.0] - 2026-09-28

- **New:** IPAM history: who changed what and when, and the network as it was at any moment.
- **Changed:** Sweep Subnet runs right on the IP Addresses page.

## [1.4.0] - 2026-09-28

- **New:** change tribe networks offline; changes are sent when the server is back.
- **New:** Sweep and ARP compare what answers with IPAM.

## [1.3.0] - 2026-09-28

- **New:** IPAM server: the tribe's shared IPAM, run as a Windows service, with offline copies on each laptop.

## [1.2.0] - 2026-09-27

- **New:** IP Addresses (IPAM), Terminal, SNMP, DHCP Servers, Packet Capture, TFTP, Syslog and Network Reset pages.
- **Changed:** a sidebar of pages, and Focus Mode (F11).

## [1.0.1] - 2026-09-24

- **New:** Ports, ARP, Connections, Switch Port, Services and Utilities pages, the Diagnostics Report and Text Size.
- **Changed:** Traceroute works like MTR, and Sweep shows MACs, vendors and names.

## [1.0.0] - 2026-09-24

- First release as NOMAD (formerly NIC Manager).
