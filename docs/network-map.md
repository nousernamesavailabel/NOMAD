# Network map

The **Network Map** page crawls your switches, routers and firewalls over SNMP and draws what's plugged into what.

Nothing needs installing on the devices, and crawling changes nothing on them.

![The Network Map page](screenshots/network-map.png)

**On this page**

- [Make a map](#make-a-map)
- [Read the map](#read-the-map)
- [The top bar](#the-top-bar)
- [Move around and find things](#move-around-and-find-things)
- [Add things by hand](#add-things-by-hand)
- [Sites and buildings](#sites-and-buildings)
- [Arrange the map](#arrange-the-map)
- [Overlays](#overlays)
- [Monitor devices](#monitor-devices)
- [Links that are gone](#links-that-are-gone)
- [Watch for new devices](#watch-for-new-devices)
- [Tribe maps](#tribe-maps)
- [Map Watcher service](#map-watcher-service)
- [Save, export and compare](#save-export-and-compare)
- [Add addresses from other pages](#add-addresses-from-other-pages)

## Make a map

1. Give your devices read access over SNMP. [SNMP Config](snmp-config.md) builds that configuration for Cisco switches.
2. Enter a core switch or your gateway, or click **Adapter's Gateway**.
3. Click **SNMP Credentials...** and add your community strings or SNMPv3 users.
4. Click **Start**.

NOMAD reads the device's CDP and LLDP neighbors, asks each neighbor for its neighbors, and so on.

When you open a saved map, the address box is filled in with the address that map was mapped from, so **Start** maps the same network again.

### While it maps

- The map is drawn as devices are found. Devices being read are ringed in green, and you can drag things around meanwhile.
- A progress bar shows how many devices are read, being read and queued, the time taken and roughly how long is left.
- The **Crawl** tab shows what each device being read is doing (which table, which VLAN, which community string).
- The same tab logs everything found and skipped, and why (outside the scope, too many hops, no answer). You can copy or save it.
- Community strings are never written to the log.

### SNMP credentials

**SNMP Credentials...** holds what to try, in order:

- community strings
- SNMPv3 users (MD5, SHA-1 or SHA-2 authentication; DES or AES-128/192/256 privacy)
- credentials for particular subnets, tried first there (type `v3:name` for a user)

NOMAD keeps one list of community strings and SNMPv3 users. The **Use on** column says which maps try each one:

| Use on | Maps that try it |
|---|---|
| **All maps** | Every map on this computer. It isn't sent to the tribe. |
| **All maps + tribe maps** | Every map on this computer, and every tribe map, including tribe maps shared later. Everyone in the tribe can use it. |
| **This map** | Only the map that's open. On a tribe map, it's shared with that map. |
| **Choose maps...** | The maps you tick, on this computer and in the tribe. Ticking a tribe map shares it with that map. Unticking one takes it off that map for everyone. |

To keep a credential to one map:

1. Open the map.
2. Click **SNMP Credentials...**.
3. Click **Add**, type the community string, and leave **Use on** as **This map**. For a credential already in the list, change its **Use on** to **This map**.
4. Click **OK**.

Notes:

- Credentials the open map doesn't try are shown in gray.
- A new map starts with the **All maps** ones. You can add more for it before you click **Start**.
- The per-subnet credentials, the community string version, the timeout and **Try SNMPv3 users before community strings** belong to the open map. So does everything under **Scope...**. A new map starts with the last ones you used.
- Credentials are saved encrypted for your Windows account. A tribe map's are shared with the tribe (see [Tribe maps](#tribe-maps)).
- Before a change shares a credential with other tribe maps, or takes one off them, NOMAD lists those maps and asks first.
- Switching **All maps + tribe maps** back to **All maps** takes the credential off only the tribe maps this computer put it on. It stays on maps where someone else added it.
- The Map Watcher keeps its own copy of each map on this computer it monitors, with that map's credentials. After changing them, click **Copy Again** and **Update Service** in **Tools** > **Map Watcher Service**.
- SNMPv3 users are tried first unless you untick that. A switch without the user says so at once, while a wrong community string waits for the timeout.
- On Catalyst switches, per-VLAN MAC tables are read with `community@vlan`, or over v3 in the `vlan-` contexts.

### Scope

**Scope...** limits the crawl to:

- subnets (by default, any private address)
- a number of hops
- a number of devices

It also sets how many devices are read at once (16 by default, up to 64 for a big network). Devices outside the scope still appear as neighbors, just without their own neighbors.

## Read the map

### Colors and outlines

| Map item | Meaning |
| --- | --- |
| Color of a device | Its kind: switch, router, firewall, wireless controller or access point |
| Dashed outline | NOMAD didn't read it itself: only seen as a neighbor, or it **pings but doesn't answer SNMP** (usually the community string or an SNMP ACL) |
| Red | It answered neither SNMP nor ping |
| Italic name | Added by hand |
| Dotted link | Drawn by hand |
| Faint dash-dot link | One end [stopped seeing it](#links-that-are-gone) |
| Small padlock | [Locked in place](#lock-icons-in-place) |
| Diamond with spokes | A [full mesh](#full-meshes), drawn as a hub. Amber when a link or two is missing |

The **Key** (in the **Map** menu) shows all of this on screen.

**Palo Alto firewalls** are found through LLDP, so turn on an LLDP profile on the interfaces facing the switches.

### Hosts

Each switch's MAC table and the ARP tables of routers and firewalls put hosts on the edge ports they're plugged into.

- Hosts are hidden until you double-click a switch, or tick **Show Hosts** for every switch.
- You then get a box per port, listing each host with its VLAN.
- The port boxes float over the map. They go under the switch, or beside it, wherever they don't cover other devices or another building. Opening them doesn't move anything or make the building's box bigger.
- **Re-arrange** keeps the hosts you opened open, and leaves room for them below their building.
- MACs learned on uplinks are left out.
- Phones get their names from CDP/LLDP.
- A port with many hosts and no neighbor is marked as a likely unmanaged switch or hypervisor.
- On Catalyst IOS, MAC tables are read per VLAN with `community@vlan`, several at once, for only the VLANs that access, voice and native trunk ports use.

### Logical (L3) view

![The Logical (L3) view](screenshots/network-map-l3.png)

The routers, L3 switches and firewalls, joined through the subnets they have addresses in, with the next hops their routes point to.

- Select a router to see its IP interfaces and routes.
- Select a subnet to see what's on it. Right-click it to sweep it.
- After the crawl, NOMAD traceroutes from this computer to what SNMP couldn't show: devices that didn't answer, next hops not on the map, and static routes' destinations.
- Those paths are drawn dashed, with `*` where a hop didn't answer. Turn this off under **Scope...**.

### Full meshes

A full mesh is four or more devices that are each linked to every other one. Drawn line by line, a mesh of eight switches needs 28 lines, which cross each other and run over the devices around them. NOMAD draws each full mesh as a hub instead: a diamond with the number of devices in it, and one spoke to each device.

- Select a device in the mesh, or hover over its spoke, to see that device's own links with their ports.
- Double-click the hub to see every link of the mesh. Double-click it again to fold them back.
- Right-click the hub for **Show Every Link**, **Select Its Devices** and **Arrange in a Ring**. **Arrange in a Ring** places the devices around an oval, so the links between them stay inside it. **Undo** puts them back.
- A spoke is red and dashed when one of that device's ports in the mesh is err-disabled, and faint when one of its links may be gone.
- When an overlay, a highlighted VLAN or Carry VLAN marks one of the mesh's links, that link is drawn as a real line.
- When the mesh's devices are in a row, their links are drawn as arcs toward the hub, so each one can be seen.
- A mesh of five or more devices with one or two links missing is still drawn as a hub. The hub is amber and says how many are missing, and its tooltip names them. When you open it, a red dashed "no link" line shows each missing link.
- On the Logical (L3) view, routers joined to each other through point-to-point subnets are a mesh too. The hub folds those subnets away, and selecting a router brings back its own.
- **Re-arrange** places the mesh's devices around the hub instead of spreading them across the layers.

To draw every line as it is, untick **Show Full Meshes as Hubs** in the **Re-arrange** menu (the arrow beside it), or in the menu you get by right-clicking the map's background or a hub. The setting is for both views.

### Tunnels

The crawl reads each router's tunnel interfaces (TUNNEL-MIB) and, on Cisco, its IKE sessions that are up (CISCO-IPSEC-FLOW-MONITOR-MIB). **Show Tunnels** (ticked) draws them as thin dashed lines:

| Color | Meaning |
| --- | --- |
| Green | Up |
| Amber | Up, but IPsec isn't |
| Red | Down |
| Gray | Not known |

How the far end is worked out:

- **Point-to-point (GRE, IPsec VTI):** the line goes to the router with the far end's address.
- **DMVPN:** a router is joined to those it has IKE sessions with (a hub's spokes, a spoke's hubs and shortcuts).
- **DMVPN router with no session to its hub:** drawn to it as down or not encrypted, when the hub (the one with the most sessions) can be told.
- **Far end not on the map:** not drawn.

A router's details list its tunnels.

While **Monitor** is on, each poll reads tunnels and IKE sessions again, so the lines and **Overlay** > **VPN Tunnels** show the tunnels as they are now. Changes are noted in the Monitor log. Turning Monitor off puts them back as the crawl found them.

This is read-only SNMP, with no SSH. Tested on IOS XE 17.4 (C8000V).

### Aruba wireless

An ArubaOS 8 Mobility Controller the crawl reaches (start from it, or let a switch's LLDP lead there) is a **Wireless controller** (WLC). Give it a read community or SNMPv3 user, as for the switches. It's read-only.

- **Access points:** NOMAD reads each AP's name, address, AP group, model, serial number, software and up or down.
- **Placement:** an AP a switch's LLDP found gets the controller's details. One on no switch the map has sits beside its controller.
- **Down APs:** drawn in red.
- **Wi-Fi clients:** hosts on their AP, a box per SSID, with MAC, IP address, computer or user name, SSID and VLAN.
- **Overlay** > **Wireless** shows each AP's controller and whether it's up.

### pfSense

A pfSense box is mapped as a firewall. A crawl and **Read Hardware Again** also read how full its disks are, shown in the device's details. A ZFS pool shows as one disk. The firewall needs **Host Resources** ticked under Services > SNMP; if it gives no disks, the crawl log says so.

## The top bar

One row of buttons:

- **Map** holds New Map, Open, Recent, Save As, Export, Compare, Monitor from a Router, the tribe's maps and the **Key**.
- **Crawl** shows where to start from, to map again or crawl from another switch. It shows anyway while there's no map or a crawl is running.
- The status line keeps to one line. Hover over it to read all of it.
- Untick **Show Details** to hide the details pane on the right and give the map the whole width. You can also drag the pane shut.

For two rows with the start row always showing, choose **View** > **Network Map Top Bar** > **Classic**.

## Move around and find things

| To do this | Do this |
| --- | --- |
| Zoom | Scroll |
| Pan | Drag the background |
| Move a device | Drag it (NOMAD remembers, even after mapping again) |
| Move what's selected a little | Arrow keys move it one grid step; Shift+arrow keys move it one step at a time |
| Drag without snapping | Hold **Alt** while you drag |
| Select several | Hold **Shift** and drag a box round them |
| Add or remove one from the selection | Ctrl+click |
| Select everything | Ctrl+A |
| Undo / redo moves, arranging and group changes | **Undo** / **Redo**, or Ctrl+Z / Ctrl+Y (last 100 changes) |
| Search the tab showing | Ctrl+F |
| Jump to a device or host | **Find**: name, IP, MAC or vendor |

**Ctrl+F** finds a device on either map, filters the rows of the Devices, Links or Hosts tab as you type, or finds text in the crawl log.

### Right-click a device

- **Connect:** SSH and the other sessions
- **Tools:** ping, SNMP and the rest
- **Crawl from Here:** adds what it finds to this map, reading only devices not read yet
- **Put at the Top**
- **Show In:** the physical or logical view, the Devices tab, the Links tab (all its links) or Assets

### The Devices, Links and Hosts tabs

These list everything, with Excel-style filters:

- Click the funnel at the left of a column's header (or right-click the header) to tick values, search them or sort.
- Filters on several columns combine, and the tab shows how many rows are left, such as Hosts (12 of 340).
- Double-click a row to see it on the map, or right-click it. On the Links tab, that shows both ends of a link.

## Add things by hand

### Hosts

A device that's turned off or unplugged while you map won't be found. To add it:

1. Right-click a switch, a port's box or the Hosts tab > **Add Host...**
2. Give its port and a name, IP or MAC.

Hand-added hosts are drawn dashed and kept when you map again. If one is later found for real, the crawl's entry takes over and keeps your name and note.

To remove hosts, right-click them, or select them on the Hosts tab and press Delete. A deleted host that's still plugged in comes back the next time you map.

### Devices

For something the crawl can't find (an unmanaged switch, or one SNMP can't reach):

- Right-click the map's background > **Add Device Here...** With no map open, this starts a new map.
- Or right-click a device > **Edit** > **Add Device Linked to This...**

Give it a name, IP address, kind and model. **Check with** sets how monitoring checks it: ping, a TCP port, or a web address. See [Web servers and devices that drop ping](#web-servers-and-devices-that-drop-ping).

A device with an address is checked over SNMP with your credentials, like the crawl's devices, and pinged while monitoring:

- Dashed with *Pings, no SNMP*: the community or an SNMP ACL is wrong.
- Red: it doesn't answer at all.

Hand-added devices are kept and checked again when you map again. Once the crawl finds the device (by its address or name), the crawl's entry takes over its links, hosts, group and note.

### Links

To link two devices yourself (a port with CDP and LLDP turned off, say):

1. Right-click one > **Edit** > **Draw Link from Here**.
2. Click the other.
3. Give the ports.

Or use **Add Link...**. A link drawn by hand goes once the crawl finds a link between the same two devices.

### Check SNMP again

**Check SNMP Again** (right-click > **Edit**) asks a device again with the credentials as they are now. One that answers is read, as with Crawl from Here. One that doesn't says why when it can (an SNMPv3 user it doesn't know, a wrong password).

## Sites and buildings

Select devices, then right-click > **Group** > **New Site, Building or Room for the 5 Devices...** to draw a labeled box round them. A building can sit inside a site, and a room inside a building.

- Drag a device into a box to add it, or out to take it out.
- Drag a box's title to move everything in it.
- Double-click the title to collapse the group into one box that keeps its links. Finding a device inside opens it again.
- Select a group to see its devices, how many are down and its links out.

Groups are saved with the map, carried over when you map again, shown in the Devices tab's Group column and exported to draw.io as boxes.

## Arrange the map

**Re-arrange** lays the map out again. It orders each layer so links cross as little as possible and keeps each device near the ones it links to.

Devices with a single link (access points, say) sit in a grid under the device they hang off. When that device also has links down to others, the grid goes off to the side.

### Layouts

Re-arrange's arrow offers:

- **Layout:** Top to Bottom, Bottom to Top, Left to Right, Right to Left, Grid or Circle (rings round the core)
- **Spacing:** Compact, Normal, Roomy or Spacious. This draws devices closer or spreads them out without laying anything out again. Re-arrange uses it from then on.
- **Keep Groups Together:** each group is laid out inside its own box, with the device that links out of it on top. Boxes are laid out as their links go, or tiled when nothing links them.

### Arrange part of the map

- Select several devices, then right-click (or use the arrow) to arrange just them where they are.
- **Spacing of the 5 Selected** draws just them closer or spreads them out, as they're arranged.
- Right-click > **Layout** to **Align** by left, center, right, top, middle or bottom edges, or **Distribute** them evenly.
- Right-click a group's title to arrange or space out just that group.
- Ctrl+click (or Shift-drag round) several sites, buildings or rooms, with devices too if you like. You can then drag, arrange, align or distribute them, and each group moves as one box.

### Snap and alignment guides

The **Snap** button beside Re-arrange helps you line things up as you drag them. Click it to turn snapping on or off. It's on to begin with.

While you drag a device, a subnet or a group's title, NOMAD pulls it into line when it comes within a few pixels of something:

- **Alignment guides:** its left edge, center or right edge (or top, middle or bottom) lines up with the same edge or center of a device or a site, building or room box near it. A pink line shows what it lines up with. Only things close to it count, so a busy map doesn't pull at it everywhere.
- **Equal spacing:** it lands the same distance from its neighbor as two other devices in the same row or column are from each other, or halfway between two neighbors. Pink marks with end ticks show the matching gaps.
- **Snap to Grid:** its center lands on the nearest grid point, shown as faint dots. The grid is off to begin with.

If a guide and the grid both pull, the guide wins. Hold **Alt** while you drag to put something just where you let go of it.

When you drag several selected devices, the one under the mouse snaps and the rest keep their places around it. Locked devices don't move, but you can line things up with them.

Snap's arrow offers:

- **Snap to Grid** (Ctrl+G) and **Alignment Guides**, each on or off.
- **Guide Strength:** Gentle, Normal or Strong. Gentle pulls only when something is almost lined up, and only to what's right beside it. Strong pulls from further away and to things further off. Normal is in between.
- **Grid Size:** Fine, Medium or Coarse.
- **Snap Selected to Grid** moves the devices selected onto the nearest grid points. With nothing selected it's **Snap All to Grid**. Locked devices stay where they are, and Undo puts the rest back.

The arrow keys move the devices and groups selected one grid step at a time, and Shift+arrow keys move them one step. Holding a key down is one step for Undo.

The grid, the guides and these settings belong to you on this PC. They aren't saved in the map, shared on tribe maps, or drawn in pictures of the map.

### Lock icons in place

Right-click a device, subnet or hop > **Lock Position** (or **Lock 5 Selected**) so it can't be moved by accident. **Unlock Position** frees it.

- A group's menu has **Lock Its Devices** and **Unlock Its Devices**.
- The arrange menu has **Lock Selected**, **Unlock Selected** and **Unlock All**.

A locked icon shows a small padlock, which pictures of the map leave out. It can still be selected and used as normal.

| Action | Locked icon |
| --- | --- |
| Dragging a selection | It stays behind |
| Dragging a group's title | It stays, and the box stretches round it |
| Re-arrange, Put at the Top | They work round it, and anything landing on it is moved along |
| Arrange, space, align, distribute | It stays, and the rest fall in around the first locked one |
| Dragging it into or out of a group | Not allowed |
| Undo | Lock and Unlock are steps for Undo, and Undo can move it |

Each view (Physical and Logical) has its own locks. They're saved with the map and kept when mapping again.

On a tribe map, locks are shared with everyone, which needs the tribe server updated. On an older server they stay on this computer until it's updated. Someone on an older NOMAD can still move locked icons, and clears the locks when their copy saves the map.

## Overlays

**Overlay** on the top bar shows one thing at a time over the physical view. The rest fades (except with Color By), and a bar over the map says what it found and what each color means. **Show All** or Esc puts the map back.

The NOMAD Dashboard's map has the same overlays, except Spanning Tree (see [Overlays on the map](dashboard.md#overlays-on-the-map)).

| Overlay | Description |
| --- | --- |
| **Highlight VLAN**, **VRF** or **Subnet** | A subnet's addresses on the devices, the switches and links carrying its VLAN, and the switches with hosts in it. A VLAN's gateway is shown only when IPAM records one |
| **Single Points of Failure** | Every device and connection that's the only way to part of the network |
| **What If It Fails?** | From a device's or link's right-click menu: what would be cut off and how many hosts, measured from the device put at the top |
| **Trunk and Port Problems** | The VLANs tab's checks, on the links |
| **Link Speed and Status** | Speed as color and thickness; links down at an end, speeds that differ, duplex mismatches |
| **Utilization and Errors** | While Monitor is on: green, amber over 30% busy, red over 70% or with errors; rates in each link's tooltip |
| **Hardware Health** | Each device green, amber or red by its hardware (see [Hardware](#hardware)), with its CPU, memory and hottest temperature on its box. Devices not read yet fade. |
| **Err-disabled Ports** | Switches with err-disabled ports red, with how many on their box, and the links on those ports dashed red. Switches with none are green, and switches whose SNMP can't say are gray (see [Err-disabled ports](#err-disabled-ports)). |
| **Spanning Tree** > a VLAN | Reads its switches, then shows the root bridge and blocking links |
| **Software Targets** | Each device on, behind or ahead of its model's software target (set on [Assets](vlans-subnets-assets.md#software-targets)) |
| **VPN Tunnels** | Tunnels between routers: green up, amber partly up, red down |
| **Wireless** | Controllers and APs: green up, red down, a dashed line from each AP to its controller |
| **Make and Model** | Each device colored by its maker, with the make and model on its box. A stack shows each member's model. |
| **Not in IPAM** | Each device red when an address is in a subnet IPAM doesn't have, amber when IPAM is missing some of its addresses, and green when IPAM has them all. The box says how many are missing. |
| **Color By** | Kind, model, software version, site, VTP domain or mode, spanning tree mode, or AP group. Every value gets its own entry in the key. After ten values, the colors repeat with a pattern (stripes, cross-hatching, dots and so on) in the colored strip on each device's box. |

The Highlight VLAN, VRF and Subnet submenus and Spanning Tree list everything on the map. When there are more than 30, the submenu shows a search box over a list that scrolls. Type part of a number or name to narrow the list, then click one or press Enter.

## Monitor devices

Tick **Monitor** and choose how often (every 10 s to 10 min) to ping every device on the map.

- Up: a green dot and the response time. The box says how long it has been up and its uptime over the last 24 hours, for example "Up 3 d · 99.98%".
- Down: a red tint and how long it has been down. A device counts as down after missing two checks in a row, so one lost ping doesn't make it flap.
- A "+" after the time means it has been that way at least that long. Monitoring started after the device last changed, so it can't say when that was.
- The details pane shows the uptime over 24 hours, 7 days and 30 days, and when the device was last checked.
- The Devices tab gets a Status column to filter on.
- The **Monitor** tab logs each device going down or coming back.
- Monitoring carries on while you use other pages, and starts again with NOMAD if it was on, even after Windows restarts.

NOMAD keeps each map's monitoring on this computer for a year. When it starts again, it picks up where it left off. A device that was up is still up since the same time. A device that changed while NOMAD was closed is logged once. The time NOMAD was closed doesn't count against anyone's uptime.

### Web servers and devices that drop ping

A web server often drops ping, so pinging it would always call it down. Give it the **Web server** kind instead (right-click it > **Edit** > **Edit Device...**, or when you add it). NOMAD then checks it by opening a TCP connection to port 443. The time the connection takes to open is the response time, just like a ping's. Nothing is sent over the connection, so the server doesn't log a request.

To check another way, change **Check with** in the same dialog. It works for any kind of device, for example a server that only answers on RDP (TCP 3389):

- **Ping**: the usual check.
- **TCP port**: up when the port accepts a connection. A refused port (nothing listening) counts as down.
- **Web address (HTTP or HTTPS)**: NOMAD fetches the address from the device's own IP address, once per check. Any answer from the web server counts as up. A server error (HTTP 5xx) counts as up with a warning: the dot turns amber and the box says, for example, "Warning: HTTP 503". Leave the address blank to fetch https:// and the device's address.

The response time is always the connection's time, not the page's, so it measures the network, the same as ping. When a device goes down, the Monitor log says why, for example "TCP 443 refused (nothing listening)" or "no answer on TCP 443". The Map Watcher and the NOMAD Dashboard check it the same way, once the Map Watcher service has been updated.

### The Map Watcher's monitoring

If the Map Watcher service monitors the map, NOMAD shows the Watcher's statuses and uptime, even with Monitor off. These are the same numbers the NOMAD Dashboard shows. The Watcher is always on, so its uptime is the fuller one. The details pane says **Monitored by** and names the Watcher's computer.

- On the Watcher's own computer, NOMAD reads it directly. You don't need to run NOMAD as administrator.
- On other computers, a tribe map's monitoring comes through the tribe server. The tribe server must be updated to this version.

With Monitor on as well, the boxes still show the Map Watcher's monitoring for the devices it monitors. The details pane shows this computer's status and uptime underneath, under **This computer**.

When this computer sees a device go down or come back before the Map Watcher does, the box shows this computer's status right away. The Map Watcher can take a minute or two to notice, because it needs two missed checks in a row. Once it agrees, the box shows the Watcher's monitoring again. While this computer's status is showing, the details pane says **Monitored by: This computer** and lists the Watcher's status underneath. If the two still disagree after five minutes, the Watcher probably can't reach the device from where it is, and the box goes back to the Watcher's status.

If the Map Watcher stops checking for ten minutes or more, the devices are grayed and say "Not checked since" and the time it last checked. The dashboard shows them the same way. Check that the Map Watcher service is running.

### Devices this computer can't reach

Devices behind a VRF, or with no route back here, can be checked from a router on the map that reaches them. This works with Cisco IOS / IOS XE routers and L3 switches.

1. Right-click them > **Tools** > **Monitor from a Router...**, or click **Router Probes...** on the Monitor tab (or **Monitor from a Router...** in the **Map** menu).
2. Check the router and VRF. NOMAD picks an interface in the device's subnet first, then the most specific route.
3. In **Source Interface**, choose the interface to ping from, or leave **Router picks**.
4. Click **Add Probes over SSH**.

NOMAD does a test ping from the router, then puts an IP SLA ICMP echo probe tagged NOMAD on it. A probe already there for the same address and VRF is reused, unless it pings from another source.

A web server, or any device checked on a TCP port or web address, gets an IP SLA TCP connect probe to that port instead (`tcp-connect <address> 443 control disable`). The **Checks** column shows which. There's no test ping for these, so the first result shows whether the router can reach the port. A TCP connect probe can't use a source interface, only a source address, so NOMAD uses the address of the interface you pick.

Monitor then reads each probe's latest result over read-only SNMP, showing the device as up or down "via R5 (vrf X)". A router not answering SNMP makes its devices **Can't check**, not down.

The probes live on the routers, so everyone monitoring the map uses the same ones. They're found again when monitoring starts and every 10 minutes. The probes list shows them all and takes them away. Nothing is saved to startup unless you tick write memory.

## Traffic graphs

The **Traffic Graphs** page (under **Capture & Logs**) graphs the traffic on any port of a switch, router or firewall on the open map, from its SNMP counters. NetFlow isn't needed.

1. Right-click a device and choose **Tools** > **Graph Traffic**, or right-click a link or a port and choose **Graph Traffic on This Link** or **Graph Traffic on This Port**. The details pane also has a **Graph** link beside each of a device's links.
2. Choose the **Port** if it isn't the one you want. Ports whose history is kept are listed first.
3. Choose how far back to look: 6 hours, 24 hours, 7 days, 30 days or a year.

The solid lines are the Map Watcher's readings. They are the same numbers the NOMAD Dashboard graphs. On the Watcher's own computer NOMAD reads them directly, and on other computers a tribe map's readings come through the tribe server, which must be updated to this version. The dashed lines are this computer's readings, shown where the Map Watcher has none. While **Monitor** is on, NOMAD keeps the readings of the same ports for a year. The port you're looking at is also read every 5 seconds while the page shows, so the right-hand end of the graph is live. These live readings are kept on this computer too, so they're still on the graph when you come back to the page. Over 7 days or more, the graph shows each hour's average, with the hour's peak in a dotted line.

The Map Watcher and Monitor keep the history of the ports at both ends of every link. Any other port, such as a bridge-domain or VLAN interface, is only read while the Traffic Graphs page shows it. To keep another port's history all the time, such as a server's port or an internet uplink, tick **Keep Its History** on the Traffic Graphs page. To choose several at once, right-click the device and choose **Tools** > **Ports to Graph...**. The choice is saved with the map, and a tribe map shares it.

## Hardware

The **Hardware** tab shows each switch's, router's and firewall's CPU, memory, temperatures, fans, power supplies and transceivers, read over SNMP. It works with Cisco IOS, IOS XE and NX-OS, Palo Alto, pfSense and Linux, and Aruba controllers.

![The Hardware tab, with a device's parts and its CPU and memory over a day](screenshots/network-map-hardware.png)

1. Turn **Monitor** on. While it's on, the hardware is read every 2 minutes. To read it once without monitoring, click **Read Now** on the Hardware tab.
2. Look at the **Health** column. Red means something is critical, such as a failed fan or power supply, a temperature past the device's critical limit, or CPU at 95% or more. Amber means a warning, such as CPU at 80% or more, memory at 90% or more, or a temperature past the device's warning limit. The cell that's out of line is colored too.
3. Click a device to see each of its parts below the table, with its reading, its state and its limits. The graph on the right shows the device's CPU and memory over time. Choose **Temperatures**, **Fan Speeds**, **Power** or **Transceiver Light** to graph those instead, and choose how far back to look.
4. Click the **Transceivers** tab beside **Parts** to see the device's SFPs and QSFPs. Each port has its receive (Rx) and transmit (Tx) power, temperature, voltage and laser bias current, with the port's description and what it connects to on the map. Hover over a reading to see the device's limits for it. Click a port to graph its Rx and Tx power over time.
5. Double-click a device to show it on the map. **Show on Map** colors every device by its health (the **Hardware Health** overlay).

CPU is the 5-minute average when the device gives one (Cisco), and the last minute's otherwise. A stack or a firewall with several CPUs shows the busiest one, and the details list them all. Temperatures, fans, power supplies and transceivers are judged by the device itself, using its own states and thresholds. Some devices give a limit the wrong way round, such as a temperature warning at or under 105 °C. NOMAD reads a limit like that as at or over, and doesn't take the device's word on it.

A transceiver with no light coming in shows **No light** and isn't judged on its receive power. This is usually a port with nothing plugged into its far end, or with the far end shut down. A port that is shut down has its laser off, so its transmit power and bias current aren't judged either. A transceiver with light that's too weak or too strong, or that runs too hot, colors the device like any other problem. Transceiver readings come from CISCO-ENTITY-SENSOR-MIB, so they show on Cisco switches and routers whose transceivers support digital optical monitoring. Copper SFPs and optics without digital optical monitoring don't report anything.

Most Cisco IOS and IOS XE devices, and IOL in a lab, only say whether each fan is working, not how fast it spins. Fan speeds show on devices that report them, such as Catalyst 9000 and Nexus switches and Palo Alto firewalls. A power supply bay with nothing in it shows as **Not present** and isn't a problem.

When the hardware changes, for example a fan fails, CPU goes over its limit, a transceiver's light gets weak, or something comes back to normal, a line goes in the Monitor log.

When the Map Watcher monitors the map, it reads the hardware too, and the **From** column says whose reading is showing. The newer one wins. The graph's solid lines are the Map Watcher's readings, and the dashed lines are this computer's, shown where the Watcher has none. On other computers, a tribe map's history comes through the tribe server, which must be updated to this version. The latest readings show on any server.

## Err-disabled ports

A Cisco switch shuts a port down by itself when something goes wrong on it. For example, BPDU guard sees a switch plugged into an edge port, port security sees a MAC address it doesn't allow, or the link goes down and up too often. The port is then err-disabled. NOMAD shows these ports on the map, lists them on the **Err-disabled** tab, and can bring them back.

### How NOMAD finds them

- Every crawl, **Crawl from Here** and **Watch** read them from switches that answer CISCO-ERR-DISABLE-MIB (Catalyst IOS and IOS XE), along with the cause and how long until auto-recovery brings the port back.
- For switches whose SNMP can't say, such as IOL in a lab and some older images, right-click the switch > **Tools** > **Check Err-disabled Ports over SSH...**, or click **Check over SSH...** on the Err-disabled tab. NOMAD runs **show interfaces status err-disabled** and **show errdisable recovery** and marks what they say.
- When the switches send syslog to the computer watching, a **%PM-4-ERR_DISABLE** message has that switch read again 45 seconds later. On a switch whose SNMP can't say, the message itself marks the port.

### On the map

- A switch with err-disabled ports has a red tag on its top edge, such as **⚠ 2 err-disabled**. Hover over the switch to see each port, its cause, and how long ago it was first seen.
- A link on an err-disabled port is drawn red and dashed, with **⊘** beside that port. The link is kept from before the port shut, so you can see what was plugged in there.
- When a switch's hosts are shown, an err-disabled port's box is red and dashed, with the cause in its title. The hosts in it are the ones last seen on that port.
- The **Err-disabled Ports** overlay colors switches with err-disabled ports red (with how many on their box), switches with none green, and switches whose SNMP can't say gray.
- To hide the tags, red links and red port boxes, untick **Overlay** > **Show Err-disabled Ports**. Tick it to show them again.

The device's details list its err-disabled ports with the cause, when each was first seen, auto-recovery, and what's linked to or last seen on it. Each port that becomes err-disabled, or is no longer err-disabled, goes in the Monitor log.

### The Err-disabled tab

The **Err-disabled** tab lists every err-disabled port on the map. It shows the switch, port and cause, when the port was first seen err-disabled, auto-recovery, what it's linked to, the hosts last seen on it, how it was found, and the switch's site, building or room. Hover over a cause to see what it usually means. Double-click a row to show the switch on the map. Right-click for **Recover Port...**, **Check This Switch over SSH...** and **Export to CSV...**.

### Recover a port

1. Right-click the port's box, the red link, or the switch (> **Recover Err-disabled Ports...**). You can also select ports on the Err-disabled tab and click **Recover Selected...**.
2. Check the window. It lists each port with its cause and what the cause usually means. Ports err-disabled by BPDU guard or a loop shut again right away unless what caused it has been unplugged, and the window warns about this.
3. For a port shut by port security, tick **Also clear port security's sticky MAC addresses** if another device should be able to use the port.
4. Choose how to log in to switches without a saved SSH session, as on Port Mirroring.
5. Click **Recover Port**. NOMAD logs in, checks the port is still err-disabled, and sends **shutdown** then **no shutdown** on it. Nothing is saved to the startup-config, because it doesn't change.
6. Read the **Result** column. About 15 seconds later NOMAD looks again and says **Up: recovered**, **Recovered, but no link** (nothing is plugged in), or **Err-disabled again** with the cause.

Each try goes in the Monitor log with who made it and how it went, and the map is updated.

## Links that are gone

A full crawl draws only the links it finds. **Crawl from Here** and **Watch** add to the map, so when they read a device again they remove the CDP/LLDP links it no longer has, if nothing else could still report them:

- both ends were read without the link
- the other end is an access point, phone or device only seen as a neighbor
- the other end no longer answers

A link to a switch that hasn't been read since is kept but drawn faint (dash-dot). Its tooltip and the Links tab say which end stopped seeing it and when. Once that switch is read, the link is settled.

To clear faint links now, right-click one (or the background, for all of them) > **Remove Links Not Seen**.

A stopped crawl, or a device whose neighbor tables timed out, removes nothing. Links drawn by hand stay.

## Watch for new devices

Tick **Watch** to have new things added to the map as they appear.

| Interval | Checks |
| --- | --- |
| Every few minutes | Each switch's CDP and LLDP neighbors (two short tables, not a whole crawl). A new neighbor means that switch is read again at once. |
| Every hour | Every switch's MAC table, for new hosts |
| Every hour, and when the map's credentials change | Devices that don't answer SNMP. One that answers now is read and turns solid. |

All the timers are on the **Watch** tab.

### New devices and hosts

New devices and hosts are tagged **NEW**: a green tag on a device, a dot beside a host, and a New column on the Devices and Hosts tabs. The tag stays until you right-click > **Mark as Seen**, or use **Mark All as Seen** on the Watch tab, which also logs what was found and where.

A host on the map in the last 30 days isn't new, and devices you deleted stay off.

### Traps and syslog

Set the switches to send syslog and SNMP traps to the computer watching. The Watch tab's **Generate SNMP Config** builds the configuration (see [SNMP Config](snmp-config.md)).

A port coming up, a CDP or LLDP change, a MAC address learned, or a port err-disabled then has that switch read 45 seconds later.

Watching shares UDP 514 with the Syslog page, carries on while you use other pages, and starts again with NOMAD if it was on. When the [Syslog Collector service](syslog.md#the-map-watcher-and-the-service) runs on the same computer, watching reads syslog from it instead of listening on UDP 514.

## Tribe maps

Share a map with everyone who has the tribe key.

**Tribe** is in the **Map** menu. On the Classic top bar it's a button.

1. **Tribe** > **Connect to the Tribe with a Key File...** It's the same key file as for [sharing IPAM](ipam-and-tribe.md#share-with-the-tribe), and connecting on either page connects both.
2. **Tribe** > **Share This Map with the Tribe...** Give the map a name. This needs the server.
3. Under **IPAM network**, select the tribe network the map belongs to. If its network is still on your computer, you can [share that too](ipam-and-tribe.md#share-it-with-a-map).

Everyone in the tribe can then open it from **Tribe**. For how the map and IPAM connect, see [Maps and IPAM together](ipam-and-tribe.md#maps-and-ipam-together).

To leave, use **Tools** > **Tribe Management** > **Disconnect from the Tribe...**. On the tribe server itself, run NOMAD as administrator and it uses the server's own key.

Shared with the tribe:

- **The map, its SNMP credentials and scope.** Credentials are kept encrypted on the server and on each computer. Changing them with **SNMP Credentials...** changes them for everyone within seconds, including the Map Watcher service. Changes are made on top of what the server has, so two people adding credentials at the same time both keep theirs, even when one of them was offline. A tribe map's credentials are never added to your own maps. If you use **Keep a Copy on This Computer Only**, the copy keeps the tribe map's credentials as its own.
- **Its IPAM network.** Setting it for a tribe map sets it for everyone. It's always one of the tribe's networks. The IPAM data itself lives in that network, not in the map.
- **Changes.** Moves, groups, hand-added items, mapping again and what watching finds reach the others within seconds.

Behavior:

- Changes merge item by item, so two people moving different devices both keep theirs. For the same item, the later change wins.
- Which groups are collapsed is each person's own.
- A tribe map opens and can be changed without the server. Changes are sent when it's back.
- Only one computer watches a tribe map at a time. The others show who, and stand by. If it stops, another takes over.

**Tribe** also renames or deletes a tribe map, or keeps a copy on this computer only.

## Map Watcher service

Watching runs where the switches can be reached, and the tribe server may not be that place. To watch while nobody has NOMAD open:

1. On a computer that's usually on, run NOMAD as administrator.
2. **Tools** > **Map Watcher Service...** and install it.
3. Tick the tribe maps to watch, and set the timers.

You can install the service before you have any maps. Leave **Take up new maps by themselves** ticked, and the service adds maps as they are made:

- A tribe map shared after the service was installed is watched and monitored within a minute. Tribe maps that were already there and left unticked stay unwatched.
- A map saved on this computer is given to the service as soon as it's saved, if NOMAD is running as administrator. If it isn't, the map waits and is given to the service the next time NOMAD runs as administrator.

To watch tribe maps, connect to the tribe before you install the service. If you connect afterwards, open **Tools** > **Map Watcher Service...** again and click **Update Service**.

The service takes over from NOMAD left open elsewhere, listens for the switches' syslog and traps (opening UDP 514 and 162 in Windows Firewall) and adds what it finds to the tribe maps. If the Syslog Collector service runs on the same computer, the Map Watcher reads syslog from it instead of listening on UDP 514.

You can also install it from **Tools** > **Services & Firewall...** (see [Services and firewall](services.md)).

### Maps that aren't shared with the tribe

The Map Watcher can also monitor maps saved on its computer. It doesn't need a tribe key for these.

1. Open the map on the Network Map page.
2. In **Tools** > **Map Watcher Service...**, under **Maps on This Computer**, click **Add the Map Open**, or **Add a Map File...** to pick one.
3. Give it a name and click **Install Service** (or **Update Service**).

The Watcher keeps a copy of the map, with the SNMP credentials set on the Network Map page. When the map changes, click **Copy Again**, then **Update Service**. The Watcher monitors these maps, but it doesn't watch them for new devices. NOMAD on that computer and the dashboard both show its monitoring of them.

Its settings and log are in `%ProgramData%\NOMAD\watcher`. To try it in a console, run `NOMAD.exe --map-watcher`.

## Save, export and compare

- **Saving:** each map is saved automatically. Reopen it with **Recent** or **Open**.
- **On startup:** the map open when NOMAD closed, a file or a tribe map, is opened again.
- **New Map** puts the open map away as it is, so **Start** makes a new one.
- **Start with a tribe map open** asks whether to start a new map or map the tribe map again for everyone.
- **Export** saves the view showing as a picture (PNG or SVG), a PDF page or a draw.io file (which Visio can import). It can also save the devices, links, hosts, VLANs or VLAN notes and warnings as CSV.
- **Export > Page (PDF)** puts the overlay or VLAN showing on the page, with what the bar over the map says about it and its key. The map is drawn as shapes, so it stays sharp when you zoom in on the PDF. The page is Letter or A4, whichever your PC uses.
- **Export > Page for Printing (PDF)** saves the same page on white, with dark text and darker colors, so it prints well.
- **Export to CSV...** on a table's right-click saves the rows the table is showing, in the order they're sorted. If a filter is on, only the rows it shows are saved. This works on the Devices, Links, Hosts and VLANs tabs.

**Compare** lists the differences from an earlier map:

- devices and links that appeared or went away
- devices that changed, such as one that stopped answering SNMP
- hosts that moved to another port

New devices are ringed in green and changed ones in amber. Double-click a difference to see it on the map.

## Add addresses from other pages

Right-click an address anywhere in NOMAD (a table, a log, a label, a map item) and choose **Add Device to Map...**, or use **Add to Map...** under Sweep's results.

1. Pick the map: the one open, a saved one, a tribe map or a new one.
2. Name the device, and optionally link it.

A map that isn't open is updated where it's kept. Tick **Show it on the Network Map page afterwards** to go and see it.

**See also:** [VLANs, subnets and assets](vlans-subnets-assets.md) covers the map's VLANs tab, Carry VLAN and how the Network Management pages work with the map.
