Design 3 different mockups for the main window of a Windows desktop app called NetGuardian. Make each one a single self-contained HTML file (inline CSS, no external libraries, no images from the internet), shown in Canvas so I can see it.

WHAT THE APP IS
NetGuardian answers one question for normal home users: "Why is my internet slow, and whose fault is it?" The users are NOT technical. Rules: zero jargon on the main screen, plain short sentences, big clear numbers, calm and trustworthy look. Window size: 1040 x 660 pixels (must also fit 880 x 560 without breaking).

THE MAIN SCREEN (Simple mode) MUST SHOW, in this order of importance:
1. The verdict: one big plain sentence with a colored status (green / amber / red), e.g. "Everything looks healthy." or "Your Wi-Fi is the slow part right now." Under it, one short reason, a small "Why?" link, and when useful, one action button (e.g. "Create report for your internet company").
2. Live speed right now: Download and Upload, large numbers (e.g. 13.9 Mbps / 1.7 Mbps), plus a small line "Your plan: 50 Mbps" with an edit pencil.
3. "Apps using your internet": the 3 busiest apps on this PC, each with its icon, name, live download/upload speed, and two buttons: "Pause" (turns off only that app's internet, app stays open; when paused the row shows "Internet paused" and a "Resume" button) and "Stop" (closes the app). One app row should be shown in the paused state.
4. "Devices on your Wi-Fi": a list of phones/TVs/laptops with friendly names (e.g. "Ali's Phone", "Living Room TV"), online status, and a "Block" button. Show 4 devices; one is "this PC".
5. A top bar with: app name + logo, a small "Router linked" status, an "Optimize" button (makes browsing feel faster, can be undone), a "Speed test" button, a version label "v2.6.1", and space for a green "Update available" button (show it in one of the 3 designs).
6. A switch "Advanced" that reveals extra technical cards (just show the switch; the advanced cards are: route map with 4 stages "Your room -> Your house -> Your street -> The world" with ms times, a 24-hour delay graph, Wi-Fi signal details, and an "ISP report" button). In ONE of the designs, show the screen with Advanced turned on.

ALSO SHOW (small, anywhere sensible)
- A gentle warning banner style for "An app is using a lot of internet" with a Pause button (it must not dominate the screen).
- An empty state for the apps list: "No app is using the internet right now."

STYLE
- Design 1: dark, calm, modern (deep navy, soft green/amber/red status colors).
- Design 2: light, clean, friendly (white/very light gray, rounded cards).
- Design 3: your best idea that is clearly different from 1 and 2 (for example a single big "health ring" in the center).
- Readable font sizes (body at least 13px), good contrast, clear spacing, no clutter, no more than 2 accent colors per design.
- Use realistic example numbers, and mark the file with a small note "sample data" in a corner.

OUTPUT
Three separate HTML files named option1.html, option2.html, option3.html. Keep element names and classes readable (for example id="verdict", id="apps-list", id="devices-list") so a developer can connect real data later.
