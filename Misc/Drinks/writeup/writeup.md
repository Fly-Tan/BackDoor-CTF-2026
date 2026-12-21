# Writeup — Drinks (Misc, 477 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Misc / Drinks — 477 pts, 111 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The only useful artifact was a bar photo. The flag wanted the place name in lowercase followed by latitude and longitude.

## Solution

The Hop House 13 coaster and sign were clues to the country, not the address. The match came from the room itself: the short tan-stone back wall, the sign recess, two shelf lights, hanging cable, white till, sockets and sink all line up with a gallery photo of Bobby's Bar inside Abbey Court Hostel on Bachelors Walk in Dublin.

The map pin was `53.3474,-6.2603`. Submitting the hostel name at that pin failed; submitting the in-house bar name worked. This was a naming issue, not a bad photo match.

**Process**

1. Check the 1079 by 1421 JPEG metadata. It contains no GPS or useful camera data. The coaster says “Made for Taste” and “Full of Irish Flavour”; Hop House 13 branding narrows the region but is common pub decor.
2. Search for the interior rather than the beer. Compare the tan stone joints, round sign recess, two lit shelves, hanging cable, old white till, type-G sockets and sink together. The venue gallery for Bobby's Bar at Abbey Court Hostel matches that arrangement.
3. Use the venue pin at 29 Bachelors Walk, Dublin: `53.3474366,-6.2603459`, rounded to four decimals as requested. The hostel listing name failed; the in-house bar name at the same coordinates was accepted.

**Flag:** `flag{bobby's bar_53.3474,-6.2603}`
