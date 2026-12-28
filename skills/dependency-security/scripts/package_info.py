"""Look up a package without installing it, and pick a version that is old enough.

Usage: python3 package_info.py npm|pypi|cargo <name> [version] [--days 7]
Exit code 1: no suitable version, the requested one is too new or withdrawn, or the version checked is known malware.
"""

import argparse
import http.client
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


MIN_AGE_DAYS = 7
MIN_WEEKLY_DOWNLOADS = 1_000_000  # below this, the user decides
MIN_PROJECT_DAYS = 365  # a young package with big numbers can be a typosquat with inflated downloads
# Official project starters with fewer downloads
TRUSTED = {("npm", "create-next-app"), ("npm", "create-vite")}


MALWARE = "KNOWN MALWARE"
OSV_ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io"}


def get(url, body=None):
    headers = {"User-Agent": "airlock-package-info", "Content-Type": "application/json"}
    data = json.dumps(body).encode() if body else None
    with urlopen(Request(url, data, headers), timeout=15) as response:
        return json.load(response)


def advisories(registry, name, version):
    """(malware, vulnerabilities): OSV.dev advisory IDs for this exact version. MAL- IDs mark known malware."""
    query = {"package": {"name": name, "ecosystem": OSV_ECOSYSTEMS[registry]}, "version": version}
    found = get("https://api.osv.dev/v1/query", query).get("vulns", [])
    # shortcut: reads the first page only, which holds up to 1,000 advisories
    malware = [v["id"] for v in found if any(i.startswith("MAL-") for i in [v["id"], *v.get("aliases", [])])]
    return malware, [v["id"] for v in found if v["id"] not in malware]


def when(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def npm(name):
    data = get(f"https://registry.npmjs.org/{name}")
    releases = {}
    for version, info in data["versions"].items():
        notes = []
        if info.get("deprecated"):
            notes.append(f"deprecated: {info['deprecated']}")
        if {"preinstall", "install", "postinstall"} & set(info.get("scripts") or {}):
            notes.append("has install scripts")
        releases[version] = (when(data["time"][version]), False, notes)
    repository = data.get("repository") or {}
    source = repository.get("url") if isinstance(repository, dict) else repository
    return releases, source, lambda: get(f"https://api.npmjs.org/downloads/point/last-week/{name}")["downloads"]


def pypi(name):
    data = get(f"https://pypi.org/pypi/{name}/json")
    releases = {}
    for version, files in data["releases"].items():
        if files:
            notes = [] if any(f["packagetype"] == "bdist_wheel" for f in files) else ["no wheel: runs code when built"]
            newest_file = max(when(f["upload_time_iso_8601"]) for f in files)
            releases[version] = (newest_file, all(f["yanked"] for f in files), notes)
    urls = data["info"].get("project_urls") or {}
    source = next((u for u in urls.values() if re.search(r"git(hub|lab)\.com|codeberg", u)), data["info"].get("home_page"))
    return releases, source, lambda: get(f"https://pypistats.org/api/packages/{name}/recent")["data"]["last_week"]


def cargo(name):
    data = get(f"https://crates.io/api/v1/crates/{name}")
    releases = {v["num"]: (when(v["created_at"]), v["yanked"], []) for v in data["versions"]}
    # crates.io counts the last 90 days
    return releases, data["crate"].get("repository"), lambda: data["crate"]["recent_downloads"] * 7 // 90


def newest(releases, cutoff):
    """Highest stable version that is not withdrawn and was published before the cutoff."""
    allowed = [
        version for version, (published, withdrawn, _) in releases.items()
        if re.fullmatch(r"\d+(\.\d+)*", version) and not withdrawn and published <= cutoff
    ]
    return max(allowed, key=lambda version: [int(part) for part in version.split(".")], default=None)


def problems(registry, name, version):
    """Reasons to ask the user before adding this exact version. Empty: common, old enough, and not withdrawn."""
    try:
        malware, vulnerable = advisories(registry, name, version)  # first: registries often remove malware
        if malware:
            return [f"{MALWARE} ({', '.join(malware)})"]
        releases, _, downloads = REGISTRIES[registry](quote(name, safe="@"))
        published, withdrawn, notes = releases[version]
        weekly = downloads()
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as error:
        return [f"lookup failed ({error!r})"]
    if registry == "npm":
        # The guard only checks bun add and bunx. Bun runs install scripts only for its default trusted list,
        # which the safety base turns off with "trustedDependencies": []. Anything else asks anyway.
        notes = [note for note in notes if note != "has install scripts"]
    found = list(notes)
    if vulnerable:
        found.append(f"known vulnerabilities ({', '.join(vulnerable)})")
    now = datetime.now(timezone.utc)
    if withdrawn:
        found.append("withdrawn by its publisher")
    if now - published < timedelta(days=MIN_AGE_DAYS):
        found.append(f"released less than {MIN_AGE_DAYS} days ago ({published:%Y-%m-%d})")
    if (registry, name) not in TRUSTED:
        if weekly < MIN_WEEKLY_DOWNLOADS:
            found.append(f"only {weekly:,} downloads a week")
        first = min(date for date, _, _ in releases.values())
        if now - first < timedelta(days=MIN_PROJECT_DAYS):
            found.append(f"first released less than a year ago ({first:%Y-%m-%d})")
    return found


REGISTRIES = {"npm": npm, "pypi": pypi, "cargo": cargo}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("registry", choices=REGISTRIES)
    parser.add_argument("name")
    parser.add_argument("version", nargs="?")
    parser.add_argument("--days", type=float, default=MIN_AGE_DAYS)
    args = parser.parse_args()

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=args.days)
    if args.version and any(MALWARE in p for p in problems(args.registry, args.name, args.version)):
        sys.exit(f"{args.name} {args.version} is {MALWARE} (OSV.dev). Never install it.")
    try:
        releases, source, downloads = REGISTRIES[args.registry](quote(args.name, safe="@"))
    except (URLError, KeyError, TimeoutError) as error:
        sys.exit(f"Lookup failed for {args.name}: {error!r}")
    if args.version and args.version not in releases:
        sys.exit(f"{args.name} has no version {args.version}.")

    def describe(version):
        published, withdrawn, notes = releases[version]
        flags = ["YANKED"] * withdrawn + [f"TOO NEW (under {args.days:g} days)"] * (published > cutoff) + notes
        return f"{version}, published {published:%Y-%m-%d} ({(now - published).days} days ago)" + "".join(f"; {f}" for f in flags)

    choice, latest = newest(releases, cutoff), newest(releases, now)
    print(f"{args.name} ({args.registry})")
    if args.version:
        print(f"Requested:        {describe(args.version)}")
    print(f"Newest allowed:   {describe(choice) if choice else 'none: no stable version is old enough'}")
    if latest and latest != choice:
        print(f"Newest release:   {describe(latest)}")
    try:
        weekly = downloads()
        print(f"Weekly downloads: {weekly:,}" + (" (LOW)" if weekly < MIN_WEEKLY_DOWNLOADS else ""))
    except (URLError, KeyError, TimeoutError, TypeError) as error:
        print(f"Weekly downloads: unknown ({error!r})")
    if releases:
        first = min(published for published, _, _ in releases.values())
        print(f"First release:    {first:%Y-%m-%d}" + (" (YOUNG)" if now - first < timedelta(days=MIN_PROJECT_DAYS) else ""))
    else:
        print("No releases")
    print(f"Source:           {source or 'not stated'}")

    checked, malware = args.version or choice, []
    if checked:
        try:
            malware, vulnerable = advisories(args.registry, args.name, checked)
            found = [f"{MALWARE}: {', '.join(malware)}"] * bool(malware) + [f"vulnerable: {', '.join(vulnerable)}"] * bool(vulnerable)
            print(f"Advisories:       {checked}: {'; '.join(found) or 'none known'} (OSV.dev)")
        except (OSError, http.client.HTTPException, ValueError, KeyError) as error:
            print(f"Advisories:       unknown ({error!r}), so ask the user")

    published, withdrawn, _ = releases[args.version] if args.version else (cutoff, choice is None, None)
    sys.exit(int(withdrawn or published > cutoff or bool(malware)))


if __name__ == "__main__":
    main()
