"""Website / service icons ("favicons") for Gatekeeper destinations.

No network requests are made here.  Icons come from three local sources, in
order of preference:

1. Real favicons already cached by installed browsers (Firefox
   ``favicons.sqlite`` and Chromium-family ``Favicons`` databases), read
   read-only in the background.
2. Known service/provider icons installed in freedesktop icon themes (for
   example Google, YouTube, GitHub, Cloudflare, Meta, Amazon, ...), matched by
   hostname, WHOIS owner or PTR hostname.
3. A crisp painted monogram or globe badge in a deterministic color.

The public helpers always return a valid pixmap when a QGuiApplication exists
and never raise.  The privacy mask is honored: masked destinations get a
neutral padlock badge and never leak a real favicon or provider logo.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import sqlite3
import threading
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from PyQt5.QtCore import QPointF, QRectF, Qt
from PyQt5.QtGui import (
    QBrush,
    QColor,
    QFont,
    QFontMetricsF,
    QGuiApplication,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)

from . import iconfiles

LOG = logging.getLogger("gatekeeper.ui.favicons")

__all__ = [
    "Provider",
    "PROVIDERS",
    "FaviconLibrary",
    "get_library",
    "preload",
    "add_loaded_callback",
    "remove_loaded_callback",
    "destination_pixmap",
    "destination_pixmap_for_view",
    "destination_pixmap_for_connection",
    "compose_badge_pixmap",
    "app_badge_pixmap",
    "app_badge_for_view",
]

# ---------------------------------------------------------------------------
# Provider / service table
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Provider:
    key: str
    label: str
    color: str
    glyph: str
    icon_names: Tuple[str, ...] = ()
    domains: Tuple[str, ...] = ()
    owners: Tuple[str, ...] = ()


# Ordered: more specific host rules first.  ``domains`` entries are matched as
# exact hosts or dot-suffixes.  ``owners`` entries match WHOIS / PTR text.
PROVIDERS: Tuple[Provider, ...] = (
    Provider(
        "youtube", "YouTube", "#FF0033", "▶",
        ("youtube", "youtube-symbolic"),
        ("youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"),
        ("youtube",),
    ),
    Provider(
        "google", "Google", "#4285F4", "G",
        ("google",),
        (
            "google.com", "google.co.uk", "google.ca", "google.de", "google.fr",
            "google.co.jp", "google.com.au", "googleapis.com", "gstatic.com",
            "googleusercontent.com", "gmail.com", "gemini.google.com",
            "googlesyndication.com", "google-analytics.com", "doubleclick.net",
            "googleadservices.com", "googleapis.cn", "google.dev",
        ),
        ("google",),
    ),
    Provider(
        "cloudflare", "Cloudflare", "#F48120", "C",
        ("cloudflare", "cloudflare-warp", "cloud"),
        (
            "cloudflare.com", "cloudflare-dns.com", "cloudflareclient.com",
            "cdnjs.cloudflare.com", "workers.dev", "pages.dev", "one.one.one.one",
        ),
        ("cloudflare",),
    ),
    Provider(
        "github", "GitHub", "#8B949E", "G",
        ("github", "git"),
        (
            "github.com", "githubusercontent.com", "githubassets.com",
            "github.io", "github.dev", "ghcr.io",
        ),
        ("github",),
    ),
    Provider(
        "gitlab", "GitLab", "#FC6D26", "G",
        ("gitlab", "git"),
        ("gitlab.com", "gitlab.io", "gitlabusercontent.com"),
        ("gitlab",),
    ),
    Provider(
        "meta", "Meta", "#0866FF", "∞",
        ("facebook", "meta"),
        (
            "facebook.com", "fb.com", "fbcdn.net", "meta.com", "instagram.com",
            "cdninstagram.com", "whatsapp.com", "whatsapp.net", "messenger.com",
            "threads.net", "oculus.com", "internet.org",
        ),
        ("meta platforms", "facebook", "instagram", "whatsapp"),
    ),
    Provider(
        "amazon", "Amazon / AWS", "#FF9900", "a",
        ("amazon", "amazon-store", "amazonclouddrive"),
        (
            "amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazonaws.com",
            "aws.amazon.com", "cloudfront.net", "media-amazon.com", "amazon-adsystem.com",
            "a2z.com", "awsstatic.com", "amazon.dev",
        ),
        ("amazon", "amazon web services", "aws"),
    ),
    Provider(
        "microsoft", "Microsoft", "#00A4EF", "M",
        ("microsoft",),
        (
            "microsoft.com", "microsoftonline.com", "msn.com", "bing.com",
            "live.com", "outlook.com", "office.com", "office365.com",
            "windows.com", "windowsupdate.com", "azure.com", "azureedge.net",
            "visualstudio.com", "aka.ms", "msedge.net", "skype.com", "xbox.com",
            "sharepoint.com", "onedrive.com",
        ),
        ("microsoft",),
    ),
    Provider(
        "apple", "Apple", "#6E7681", "A",
        ("apple",),
        (
            "apple.com", "icloud.com", "mzstatic.com", "itunes.com",
            "appstore.com", "cdn-apple.com", "aaplimg.com",
        ),
        ("apple",),
    ),
    Provider(
        "akamai", "Akamai", "#009BDE", "A",
        (),
        ("akamai.net", "akamaiedge.net", "akamaized.net", "akamaihd.net", "edgesuite.net", "edgekey.net"),
        ("akamai",),
    ),
    Provider(
        "fastly", "Fastly", "#FF282D", "F",
        (),
        ("fastly.net", "fastlylb.net", "fastly-edge.com"),
        ("fastly",),
    ),
    Provider(
        "digitalocean", "DigitalOcean", "#0080FF", "D",
        (),
        ("digitalocean.com", "digitaloceanspaces.com", "ondigitalocean.app"),
        ("digitalocean", "digital ocean"),
    ),
    Provider(
        "hetzner", "Hetzner", "#D50C2D", "H",
        (),
        ("hetzner.com", "hetzner.de", "your-server.de", "hetzner.cloud"),
        ("hetzner",),
    ),
    Provider(
        "ovh", "OVHcloud", "#2B6CB0", "O",
        (),
        ("ovh.com", "ovh.net", "ovhcloud.com", "ovh.co.uk", "kimsufi.com", "soyoustart.com"),
        ("ovh", "ovhcloud"),
    ),
    Provider(
        "oracle", "Oracle", "#F80000", "O",
        (),
        ("oracle.com", "oraclecloud.com", "oracledb.com", "oracleimg.com"),
        ("oracle",),
    ),
    Provider(
        "netflix", "Netflix", "#E50914", "N",
        ("netflix", "netflix-desktop"),
        ("netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"),
        ("netflix",),
    ),
    Provider(
        "spotify", "Spotify", "#1DB954", "S",
        ("spotify", "spotify-client"),
        ("spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi"),
        ("spotify",),
    ),
    Provider(
        "discord", "Discord", "#5865F2", "D",
        ("discord", "discord-bin"),
        ("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discordcdn.com", "discordstatus.com"),
        ("discord",),
    ),
    Provider(
        "telegram", "Telegram", "#229ED9", "T",
        ("telegram", "telegram-desktop"),
        ("telegram.org", "t.me", "telegram.me", "telegram-cdn.org", "telesco.pe", "tdesktop.com"),
        ("telegram",),
    ),
    Provider(
        "twitter", "X (Twitter)", "#1D9BF0", "X",
        ("twitter-x", "twitter", "x"),
        ("twitter.com", "x.com", "twimg.com", "t.co", "twitter.co"),
        ("twitter", "x corp"),
    ),
    Provider(
        "reddit", "Reddit", "#FF4500", "R",
        ("reddit",),
        ("reddit.com", "redd.it", "redditstatic.com", "redditmedia.com", "reddituploads.com"),
        ("reddit",),
    ),
    Provider(
        "tiktok", "TikTok", "#25F4EE", "T",
        ("tiktok",),
        ("tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com", "musical.ly", "bytedance.com"),
        ("tiktok", "bytedance"),
    ),
    Provider(
        "wikipedia", "Wikipedia / Wikimedia", "#636466", "W",
        ("wikipedia",),
        ("wikipedia.org", "wikimedia.org", "wikidata.org", "wmflabs.org", "wiktionary.org", "w.wiki"),
        ("wikimedia", "wikipedia"),
    ),
    Provider(
        "mozilla", "Mozilla / Firefox", "#FF7139", "M",
        ("firefox", "mozilla", "thunderbird"),
        ("mozilla.org", "mozilla.net", "mozilla.com", "firefox.com", "mzl.la", "cdn.mozilla.net"),
        ("mozilla", "firefox"),
    ),
    Provider(
        "proton", "Proton", "#6D4AFF", "P",
        ("protonmail", "protonmail-desktop"),
        ("proton.me", "protonmail.com", "protonvpn.com", "pm.me", "protonmail.ch"),
        ("proton",),
    ),
    Provider(
        "dropbox", "Dropbox", "#0061FF", "D",
        ("dropbox",),
        ("dropbox.com", "dropboxstatic.com", "dropboxusercontent.com", "db.tt"),
        ("dropbox",),
    ),
    Provider(
        "steam", "Steam / Valve", "#1B2838", "S",
        ("steam", "applications-games"),
        ("steampowered.com", "steamcommunity.com", "steamstatic.com", "steamusercontent.com", "steamgames.com", "valvesoftware.com"),
        ("valve", "steam"),
    ),
    Provider(
        "openai", "OpenAI / ChatGPT", "#10A37F", "AI",
        ("openai", "chatgpt"),
        ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "chat.openai.com"),
        ("openai",),
    ),
    Provider(
        "anthropic", "Anthropic / Claude", "#D97757", "C",
        ("anthropic", "claude"),
        ("anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"),
        ("anthropic",),
    ),
    Provider(
        "vercel", "Vercel", "#4B5563", "▲",
        ("vercel",),
        ("vercel.com", "vercel.app", "now.sh", "zeit.co", "vercel-dns.com"),
        ("vercel",),
    ),
    Provider(
        "netlify", "Netlify", "#00C7B7", "N",
        ("netlify",),
        ("netlify.com", "netlify.app", "netlify.dev"),
        ("netlify",),
    ),
    Provider(
        "shopify", "Shopify", "#7AB55C", "S",
        ("shopify",),
        ("shopify.com", "myshopify.com", "shopifycdn.com", "shopifyapps.com", "cdn.shopify.com"),
        ("shopify",),
    ),
    Provider(
        "stripe", "Stripe", "#635BFF", "S",
        ("stripe",),
        ("stripe.com", "stripe.network", "stripecdn.com", "stripe.io"),
        ("stripe",),
    ),
    Provider(
        "paypal", "PayPal", "#003087", "P",
        ("paypal",),
        ("paypal.com", "paypalobjects.com", "paypal.me", "braintreegateway.com"),
        ("paypal",),
    ),
    Provider(
        "slack", "Slack", "#4A154B", "S",
        ("slack",),
        ("slack.com", "slack-edge.com", "slack-msgs.com", "slackb.com", "slack-imgs.com"),
        ("slack",),
    ),
    Provider(
        "twilio", "Twilio / SendGrid", "#F22F46", "T",
        ("twilio",),
        ("twilio.com", "twimg.com", "sendgrid.net", "sendgrid.com", "twilio.com", "twiliocdn.com"),
        ("twilio", "sendgrid"),
    ),
    Provider(
        "cloudinary", "Cloudinary", "#3448C5", "C",
        ("cloudinary",),
        ("cloudinary.com", "res.cloudinary.com"),
        ("cloudinary",),
    ),
    Provider(
        "jsdelivr", "jsDelivr", "#E84D3D", "J",
        ("jsdelivr",),
        ("jsdelivr.net", "jsdelivr.com", "cdn.jsdelivr.net"),
        ("jsdelivr",),
    ),
    Provider(
        "unpkg", "unpkg", "#374151", "U",
        ("unpkg",),
        ("unpkg.com",),
        ("unpkg",),
    ),
    Provider(
        "salesforce", "Salesforce", "#00A1E0", "S",
        ("salesforce",),
        ("salesforce.com", "force.com", "salesforceliveagent.com", "sfdcstatic.com", "lightning.force.com"),
        ("salesforce",),
    ),
    Provider(
        "adobe", "Adobe", "#FF0000", "A",
        ("adobe",),
        ("adobe.com", "adobe.io", "typekit.com", "adobedtm.com", "adobelogin.com", "behance.net"),
        ("adobe",),
    ),
    Provider(
        "yahoo", "Yahoo", "#6001D2", "Y",
        ("yahoo",),
        ("yahoo.com", "yimg.com", "yahoo.net", "yahoodns.net", "yahoo.co.jp"),
        ("yahoo",),
    ),
    Provider(
        "duckduckgo", "DuckDuckGo", "#DE5833", "D",
        ("duckduckgo",),
        ("duckduckgo.com", "ddg.gg", "duck.com"),
        ("duckduckgo",),
    ),
    Provider(
        "brave", "Brave", "#FB542B", "B",
        ("brave-browser", "brave"),
        ("brave.com", "bravesoftware.com", "brave-browser.com", "basicattentiontoken.org"),
        ("brave",),
    ),
    Provider(
        "mullvad", "Mullvad", "#FFD524", "M",
        ("mullvad-vpn", "mullvad-browser"),
        ("mullvad.net", "mullvad.com"),
        ("mullvad",),
    ),
    Provider(
        "nordvpn", "NordVPN", "#4687FF", "N",
        ("nordvpn",),
        ("nordvpn.com", "nordvpn.net", "nordCDN.com"),
        ("nordvpn", "nord security"),
    ),
    Provider(
        "archiveorg", "Internet Archive", "#000000", "IA",
        ("internet-archive",),
        ("archive.org", "archive.dev", "openlibrary.org", "waybackmachine.org"),
        ("internet archive", "archive.org"),
    ),
    Provider(
        "canonical", "Canonical / Ubuntu", "#E95420", "U",
        ("ubuntu", "canonical"),
        ("ubuntu.com", "canonical.com", "snapcraft.io", "launchpad.net", "snapd.io"),
        ("canonical", "ubuntu"),
    ),
    Provider(
        "redhat", "Red Hat", "#EE0000", "R",
        ("redhat",),
        ("redhat.com", "fedoraproject.org", "getfedora.org"),
        ("red hat", "redhat"),
    ),
    Provider(
        "kde", "KDE", "#3DAEE9", "K",
        ("kde",),
        ("kde.org", "kde.org", "kdeconnect.kde.org", "invent.kde.org", "bugs.kde.org"),
        ("kde",),
    ),
    Provider(
        "debian", "Debian", "#A80030", "D",
        ("debian",),
        ("debian.org", "debian.net", "deb.debian.org"),
        ("debian", "debian project"),
    ),
    Provider(
        "tor", "Tor Project", "#7D4698", "T",
        ("tor",),
        ("torproject.org", "torproject.net", "tpo.im"),
        ("tor project",),
    ),
    Provider(
        "npm", "npm", "#CB3837", "npm",
        ("npm",),
        ("npmjs.com", "npmjs.org", "npm.im", "registry.npmjs.org"),
        ("npm",),
    ),
    Provider(
        "pypi", "PyPI", "#3775A9", "P",
        ("pypi",),
        ("pypi.org", "pythonhosted.org", "files.pythonhosted.org"),
        ("pypi",),
    ),
    Provider(
        "docker", "Docker", "#2496ED", "D",
        ("docker",),
        ("docker.com", "docker.io", "dockerhub.com", "registry-1.docker.io", "production.cloudflare.docker.com"),
        ("docker",),
    ),
    Provider(
        "gstatic", "Google", "#4285F4", "G",
        ("google",),
        ("gstatic.com",),
        ("google",),
    ),
)

# Quick lookup by provider key for UI hints/tests.
PROVIDER_BY_KEY: Dict[str, Provider] = {}
_ORDERED_PROVIDERS_LIST: List[Provider] = []
for _provider in PROVIDERS:
    if _provider.key in PROVIDER_BY_KEY:
        continue
    PROVIDER_BY_KEY[_provider.key] = _provider
    _ORDERED_PROVIDERS_LIST.append(_provider)
_ORDERED_PROVIDERS: Tuple[Provider, ...] = tuple(_ORDERED_PROVIDERS_LIST)

# ---------------------------------------------------------------------------
# Library: browser favicon databases
# ---------------------------------------------------------------------------


def _normalize_host(value: object) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower()
    if not text:
        return ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.rstrip(".")
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        ipaddress.ip_address(text)
        return ""
    except ValueError:
        pass
    if "/" in text:
        text = text.split("/", 1)[0]
    if text.startswith("www."):
        text = text[4:]
    if not text or " " in text or len(text) > 253:
        return ""
    if "." not in text:
        return ""
    return text


def _host_from_url(url: object) -> str:
    if not url:
        return ""
    text = str(url).strip()
    if text.startswith("fake-favicon-uri:"):
        text = text[len("fake-favicon-uri:"):]
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.hostname or ""
    except Exception:
        host = ""
    return _normalize_host(host)


def _host_variants(host: str) -> List[str]:
    host = _normalize_host(host)
    if not host:
        return []
    out = [host]
    if host.startswith("www."):
        out.append(host[4:])
    labels = host.split(".")
    # Progressively shorter parent domains (stop before a bare TLD).
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        if parent not in out:
            out.append(parent)
    return out


def _default_firefox_dirs() -> List[str]:
    homes = [
        "~/.mozilla/firefox",
        "~/.config/mozilla/firefox",
        "~/snap/firefox/common/.mozilla/firefox",
        "~/.var/app/org.mozilla.firefox/.mozilla/firefox",
        "~/.var/app/org.mozilla.firefox/.config/mozilla/firefox",
    ]
    return [os.path.expanduser(p) for p in homes]


def _default_chromium_dirs() -> List[str]:
    homes = [
        "~/.config/google-chrome",
        "~/.config/chromium",
        "~/.config/BraveSoftware/Brave-Browser",
        "~/.config/microsoft-edge",
        "~/.config/vivaldi",
        "~/.config/opera",
        "~/snap/chromium/common/chromium",
        "~/.var/app/com.google.Chrome/config/google-chrome",
        "~/.var/app/org.chromium.Chromium/config/chromium",
        "~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
    ]
    return [os.path.expanduser(p) for p in homes]


def _profile_db_paths(bases: Iterable[str], filename: str) -> List[str]:
    found: List[str] = []
    for base in bases:
        try:
            if not os.path.isdir(base):
                continue
            with os.scandir(base) as it:
                entries = sorted(it, key=lambda e: e.name)
            for entry in entries:
                try:
                    if not entry.is_dir():
                        continue
                    candidate = os.path.join(entry.path, filename)
                    if os.path.isfile(candidate):
                        found.append(candidate)
                except OSError:
                    continue
        except Exception:
            continue
    return found


def _open_sqlite_ro(path: str) -> Optional[sqlite3.Connection]:
    try:
        uri = "file:" + urllib.parse.quote(path) + "?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=1.0)
        con.execute("PRAGMA query_only = ON")
        return con
    except Exception:
        LOG.debug("could not open favicon database %s", path, exc_info=True)
        return None


def _icon_score(width: int) -> int:
    # Prefer 32-64 px favicons; slightly prefer larger than tiny ones.
    try:
        w = int(width or 0)
    except Exception:
        w = 0
    if w <= 0:
        # Unknown width (some Chromium schemas have no width/height column):
        # score neutrally instead of rejecting the icon as the worst match.
        return 48
    if w > 256:
        return 900 + w
    return abs(w - 48)


class FaviconLibrary:
    """Local favicon cache loaded from browser databases in the background."""

    MAX_ICON_BYTES = 262_144
    MAX_HOSTS = 20_000

    def __init__(
        self,
        firefox_dirs: Optional[Sequence[str]] = None,
        chromium_dirs: Optional[Sequence[str]] = None,
    ):
        self._firefox_dirs = list(firefox_dirs) if firefox_dirs is not None else None
        self._chromium_dirs = list(chromium_dirs) if chromium_dirs is not None else None
        self._lock = threading.RLock()
        self._host_icons: Dict[str, bytes] = {}
        self._loaded = False
        self._loading = False
        self._thread: Optional[threading.Thread] = None
        self._loaded_callbacks: List[Callable[[], None]] = []
        # Scores parallel the bytes in a hosts mapping so _store_icon can keep
        # the best icon deterministically across databases/schema passes.
        self._store_scores: Dict[str, int] = {}

    @property
    def loaded(self) -> bool:
        with self._lock:
            return self._loaded

    @staticmethod
    def _same_callback(a: object, b: object) -> bool:
        if a is b:
            return True
        try:
            return bool(a == b)
        except Exception:
            return False

    def add_loaded_callback(self, callback: Callable[[], None]) -> None:
        """Call ``callback`` once the background favicon load finishes.

        If the library has already loaded, the callback is invoked immediately.
        Callbacks run off the UI thread for background loads; callers that
        touch Qt widgets should marshal to their own thread (for example via a
        queued signal).
        """
        if not callable(callback):
            return
        run_now = False
        with self._lock:
            if self._loaded:
                run_now = True
            elif not any(
                self._same_callback(existing, callback)
                for existing in self._loaded_callbacks
            ):
                self._loaded_callbacks.append(callback)
        if run_now:
            try:
                callback()
            except Exception:
                LOG.debug("favicon loaded callback failed", exc_info=True)

    def remove_loaded_callback(self, callback: Callable[[], None]) -> None:
        """Unregister one or more copies of ``callback`` safely."""
        if not callable(callback):
            return
        with self._lock:
            self._loaded_callbacks = [
                existing
                for existing in self._loaded_callbacks
                if not self._same_callback(existing, callback)
            ]

    def _run_loaded_callbacks(self, callbacks: List[Callable[[], None]]) -> None:
        for callback in callbacks:
            try:
                callback()
            except Exception:
                LOG.debug("favicon loaded callback failed", exc_info=True)

    def start_background_load(self) -> None:
        with self._lock:
            if self._loaded or self._loading:
                return
            self._loading = True
            thread = threading.Thread(
                target=self._background_load, name="gatekeeper-favicons", daemon=True
            )
            self._thread = thread
        try:
            thread.start()
        except Exception:
            with self._lock:
                self._loading = False
                self._thread = None

    def _background_load(self) -> None:
        try:
            self._load_into_memory()
        except Exception:
            with self._lock:
                self._loaded = True
                self._loading = False
                callbacks = list(self._loaded_callbacks)
                self._loaded_callbacks.clear()
            self._run_loaded_callbacks(callbacks)

    def load_sync(self) -> None:
        """Load browser databases synchronously (used by tests/startup)."""
        with self._lock:
            if self._loaded:
                return
            self._loading = True
        self._load_into_memory()

    def _load_into_memory(self) -> None:
        hosts: Dict[str, bytes] = {}
        scores: Dict[str, int] = {}
        callbacks: List[Callable[[], None]] = []
        try:
            ff_dirs = (
                self._firefox_dirs
                if self._firefox_dirs is not None
                else _default_firefox_dirs()
            )
            for db_path in _profile_db_paths(ff_dirs, "favicons.sqlite"):
                try:
                    self._read_firefox_db(db_path, hosts, scores)
                except Exception:
                    LOG.debug(
                        "failed reading Firefox favicon database %s",
                        db_path,
                        exc_info=True,
                    )
                    continue
            cr_dirs = (
                self._chromium_dirs
                if self._chromium_dirs is not None
                else _default_chromium_dirs()
            )
            for db_path in _profile_db_paths(cr_dirs, "Favicons"):
                try:
                    self._read_chromium_db(db_path, hosts, scores)
                except Exception:
                    LOG.debug(
                        "failed reading Chromium favicon database %s",
                        db_path,
                        exc_info=True,
                    )
                    continue
        finally:
            with self._lock:
                self._host_icons = hosts
                self._store_scores = scores
                self._loaded = True
                self._loading = False
                callbacks = list(self._loaded_callbacks)
                self._loaded_callbacks.clear()
        self._run_loaded_callbacks(callbacks)

    def _store_icon(
        self,
        hosts: Dict[str, bytes],
        host: str,
        width: int,
        data: bytes,
        scores: Optional[Dict[str, int]] = None,
    ) -> None:
        if not host or not data:
            return
        if len(data) < 16 or len(data) > self.MAX_ICON_BYTES:
            return
        if scores is None:
            scores = self._store_scores
            if not hosts:
                scores.clear()
        score = _icon_score(width)
        payload = bytes(data)

        def consider(key: str) -> bool:
            existing = hosts.get(key)
            if existing is None:
                if len(hosts) >= self.MAX_HOSTS:
                    return False
                hosts[key] = payload
                scores[key] = score
                return True
            previous = scores.get(key)
            if previous is None:
                previous = _icon_score(0)
            if score < previous:
                hosts[key] = payload
                scores[key] = score
                return True
            if key not in scores:
                scores[key] = previous
            return False

        # Store the primary host and a www-less alias for convenience.  A
        # tie keeps the first match deterministically; only a strictly better
        # score replaces existing bytes.
        if not consider(host):
            return
        if host.startswith("www.") and len(host) > 4:
            consider(host[4:])

    def _read_firefox_db(
        self,
        path: str,
        hosts: Dict[str, bytes],
        scores: Optional[Dict[str, int]] = None,
    ) -> None:
        con = _open_sqlite_ro(path)
        if con is None:
            return
        try:
            best: Dict[str, Tuple[int, int, bytes]] = {}
            query = (
                "SELECT p.page_url, i.width, i.data "
                "FROM moz_pages_w_icons AS p "
                "JOIN moz_icons_to_pages AS ip ON ip.page_id = p.id "
                "JOIN moz_icons AS i ON i.id = ip.icon_id "
                "WHERE i.data IS NOT NULL "
                "AND i.width >= 16 AND i.width <= 128 "
                "AND length(i.data) >= 16 AND length(i.data) <= ?"
            )
            try:
                rows = con.execute(query, (self.MAX_ICON_BYTES,))
                for page_url, width, data in rows:
                    host = _host_from_url(page_url)
                    if not host:
                        continue
                    try:
                        w = int(width or 0)
                    except Exception:
                        w = 0
                    blob = bytes(data)
                    if not blob:
                        continue
                    previous = best.get(host)
                    score = _icon_score(w)
                    if previous is None or score < previous[0]:
                        best[host] = (score, w, blob)
                        if len(best) >= self.MAX_HOSTS:
                            break
            except sqlite3.Error:
                LOG.debug(
                    "Firefox favicon query failed for %s", path, exc_info=True
                )
            for host, (_score, width, blob) in best.items():
                self._store_icon(hosts, host, width, blob, scores)
        finally:
            try:
                con.close()
            except Exception:
                pass

    def _read_chromium_db(
        self,
        path: str,
        hosts: Dict[str, bytes],
        scores: Optional[Dict[str, int]] = None,
    ) -> None:
        con = _open_sqlite_ro(path)
        if con is None:
            return
        try:
            try:
                tables = {
                    row[0]
                    for row in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
            except sqlite3.Error:
                LOG.debug(
                    "Chromium favicon schema inspection failed for %s",
                    path,
                    exc_info=True,
                )
                return
            if not {"icon_mapping", "favicons"} <= tables:
                return
            try:
                favicon_cols = {
                    row[1] for row in con.execute("PRAGMA table_info(favicons)")
                }
            except sqlite3.Error:
                LOG.debug(
                    "Chromium favicons columns lookup failed for %s",
                    path,
                    exc_info=True,
                )
                return
            bitmap_cols: set = set()
            if "favicon_bitmaps" in tables:
                try:
                    bitmap_cols = {
                        row[1]
                        for row in con.execute(
                            "PRAGMA table_info(favicon_bitmaps)"
                        )
                    }
                except sqlite3.Error:
                    LOG.debug(
                        "Chromium favicon_bitmaps columns lookup failed for %s",
                        path,
                        exc_info=True,
                    )
                    bitmap_cols = set()
            type_filter = (
                " AND f.icon_type = 1" if "icon_type" in favicon_cols else ""
            )
            queries: List[str] = []
            # Modern Chromium profile schema: image blobs live in
            # favicon_bitmaps.image_data joined through favicon id.
            if (
                "favicon_bitmaps" in tables
                and {"icon_id", "image_data"} <= bitmap_cols
            ):
                if "width" in bitmap_cols:
                    width_expr = "b.width"
                    width_filter = (
                        f"AND {width_expr} >= 16 AND {width_expr} <= 128 "
                    )
                elif "height" in bitmap_cols:
                    width_expr = "b.height"
                    width_filter = (
                        f"AND {width_expr} >= 16 AND {width_expr} <= 128 "
                    )
                else:
                    width_expr = "NULL"
                    width_filter = ""
                queries.append(
                    "SELECT m.page_url, "
                    + width_expr
                    + ", b.image_data "
                    "FROM icon_mapping AS m "
                    "JOIN favicon_bitmaps AS b ON b.icon_id = m.icon_id "
                    "JOIN favicons AS f ON f.id = m.icon_id "
                    "WHERE b.image_data IS NOT NULL "
                    + width_filter
                    + "AND length(b.image_data) >= 16 "
                    "AND length(b.image_data) <= ?"
                    + type_filter
                )
            # Legacy Chromium schema: blobs live in favicons.data.
            if "data" in favicon_cols:
                if "width" in favicon_cols:
                    width_expr = "f.width"
                    width_filter = (
                        f"AND {width_expr} >= 16 AND {width_expr} <= 128 "
                    )
                elif "height" in favicon_cols:
                    width_expr = "f.height"
                    width_filter = (
                        f"AND {width_expr} >= 16 AND {width_expr} <= 128 "
                    )
                else:
                    width_expr = "NULL"
                    width_filter = ""
                queries.append(
                    "SELECT m.page_url, "
                    + width_expr
                    + ", f.data "
                    "FROM icon_mapping AS m "
                    "JOIN favicons AS f ON f.id = m.icon_id "
                    "WHERE f.data IS NOT NULL "
                    + width_filter
                    + "AND length(f.data) >= 16 AND length(f.data) <= ?"
                    + type_filter
                )
            if not queries:
                LOG.debug(
                    "Unsupported Chromium favicon schema in %s (favicons=%s, bitmaps=%s)",
                    path,
                    sorted(favicon_cols),
                    sorted(bitmap_cols),
                )
                return
            best: Dict[str, Tuple[int, int, bytes]] = {}
            for query in queries:
                try:
                    for page_url, width, data in con.execute(
                        query, (self.MAX_ICON_BYTES,)
                    ):
                        host = _host_from_url(page_url)
                        if not host:
                            continue
                        try:
                            w = int(width or 0)
                        except Exception:
                            w = 0
                        blob = bytes(data)
                        if not blob:
                            continue
                        previous = best.get(host)
                        score = _icon_score(w)
                        if previous is None or score < previous[0]:
                            best[host] = (score, w, blob)
                            if len(best) >= self.MAX_HOSTS:
                                break
                except sqlite3.Error:
                    LOG.debug(
                        "Chromium favicon query failed for %s", path, exc_info=True
                    )
                if len(best) >= self.MAX_HOSTS:
                    break
            for host, (_score, width, blob) in best.items():
                self._store_icon(hosts, host, width, blob, scores)
        finally:
            try:
                con.close()
            except Exception:
                pass

    def icon_bytes_for_host(self, host: str) -> Optional[bytes]:
        if not host:
            return None
        if not self.loaded:
            self.start_background_load()
            return None
        with self._lock:
            table = self._host_icons
            for candidate in _host_variants(host):
                blob = table.get(candidate)
                if blob:
                    return blob
            return None

    def has_host(self, host: str) -> bool:
        return self.icon_bytes_for_host(host) is not None

    def host_count(self) -> int:
        with self._lock:
            return len(self._host_icons)


_DEFAULT_LIBRARY: Optional[FaviconLibrary] = None
_DEFAULT_LIBRARY_LOCK = threading.Lock()


def get_library() -> FaviconLibrary:
    global _DEFAULT_LIBRARY
    if _DEFAULT_LIBRARY is None:
        with _DEFAULT_LIBRARY_LOCK:
            if _DEFAULT_LIBRARY is None:
                _DEFAULT_LIBRARY = FaviconLibrary()
    return _DEFAULT_LIBRARY


def preload() -> None:
    """Kick off the local browser favicon scan without blocking the UI."""
    try:
        get_library().start_background_load()
    except Exception:
        pass


def add_loaded_callback(callback: Callable[[], None]) -> None:
    """Register a callback run once the default favicon library finishes loading."""
    try:
        get_library().add_loaded_callback(callback)
    except Exception:
        LOG.debug("could not register favicon loaded callback", exc_info=True)


def remove_loaded_callback(callback: Callable[[], None]) -> None:
    """Unregister a callback from the default favicon library."""
    with _DEFAULT_LIBRARY_LOCK:
        library = _DEFAULT_LIBRARY
    if library is None:
        return
    try:
        library.remove_loaded_callback(callback)
    except Exception:
        LOG.debug("could not remove favicon loaded callback", exc_info=True)


# ---------------------------------------------------------------------------
# Provider matching
# ---------------------------------------------------------------------------


def _host_matches(host: str, domains: Sequence[str]) -> bool:
    host = _normalize_host(host)
    if not host or not domains:
        return False
    for raw in domains:
        domain = str(raw or "").strip().lower().lstrip(".")
        if not domain:
            continue
        if host == domain or host.endswith("." + domain):
            return True
        if "." not in domain and (host == domain or host.startswith(domain + ".") or ("." + domain + ".") in host):
            return True
    return False


def provider_for(
    host: str = "",
    owner: str = "",
    ptr_text: str = "",
) -> Optional[Provider]:
    """Return the best-known provider for destination metadata.

    Priority: verified destination hostname, WHOIS owner, PTR hostname,
    then loose keyword matches in PTR text.
    """
    host_norm = _normalize_host(host)
    if host_norm:
        for provider in _ORDERED_PROVIDERS:
            if provider.domains and _host_matches(host_norm, provider.domains):
                return provider

    owner_l = str(owner or "").strip().lower()
    if owner_l:
        for provider in _ORDERED_PROVIDERS:
            for keyword in provider.owners:
                if keyword and keyword in owner_l:
                    return provider

    ptr_norm = _normalize_host(ptr_text)
    if ptr_norm:
        for provider in _ORDERED_PROVIDERS:
            if provider.domains and _host_matches(ptr_norm, provider.domains):
                return provider

    ptr_l = str(ptr_text or "").lower()
    if ptr_l:
        for provider in _ORDERED_PROVIDERS:
            for keyword in provider.owners:
                if keyword and keyword in ptr_l:
                    return provider
    return None


# ---------------------------------------------------------------------------
# Painted badges / favicon rendering
# ---------------------------------------------------------------------------


def _has_gui_app() -> bool:
    try:
        app = QGuiApplication.instance()
        return app is not None and isinstance(app, QGuiApplication)
    except Exception:
        return False


def _blank(size: int) -> QPixmap:
    size = max(4, int(size))
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    return pm


def _clamp(value: float) -> int:
    return int(max(0, min(255, round(value))))


def _luminance(color: QColor) -> float:
    def linear(v: int) -> float:
        c = v / 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return (
        0.2126 * linear(color.red())
        + 0.7152 * linear(color.green())
        + 0.0722 * linear(color.blue())
    )


def _contrast_text(color: QColor) -> QColor:
    white = QColor("#ffffff")
    dark = QColor("#0b1020")
    lw = _luminance(white)
    ld = _luminance(dark)
    lc = _luminance(color)
    cw = (max(lw, lc) + 0.05) / (min(lw, lc) + 0.05)
    cd = (max(ld, lc) + 0.05) / (min(ld, lc) + 0.05)
    return white if cw >= cd else dark


def _hue_color(seed: str) -> QColor:
    digest = hashlib.sha1((seed or "?").encode("utf-8", "replace")).digest()
    hue = int.from_bytes(digest[:2], "big") % 360
    sat = 135 + (digest[2] % 70)
    val = 152 + (digest[3] % 55)
    return QColor.fromHsv(hue, sat, val)


def _font(pixel_size: float, bold: bool = True) -> QFont:
    font = QFont("Sans Serif")
    font.setBold(bool(bold))
    font.setPixelSize(max(5, int(round(pixel_size))))
    try:
        font.setStyleStrategy(QFont.PreferAntialias)
    except Exception:
        pass
    return font


def _draw_centered(
    painter: QPainter, cx: float, cy: float, text: str, font: QFont, color: QColor
) -> None:
    if not text:
        return
    try:
        painter.setFont(font)
        painter.setPen(QPen(color))
        metrics = QFontMetricsF(font)
        bounds = metrics.boundingRect(text)
        x = cx - (bounds.left() + bounds.width() / 2.0)
        y = cy - (bounds.top() + bounds.height() / 2.0)
        painter.drawText(QPointF(x, y), text)
    except Exception:
        pass


def _draw_globe(painter: QPainter, rect: QRectF, pen: QPen) -> None:
    painter.save()
    try:
        painter.setBrush(Qt.NoBrush)
        painter.setPen(pen)
        painter.drawEllipse(rect)
        cx = rect.center().x()
        cy = rect.center().y()
        rx = rect.width() / 2.0
        ry = rect.height() / 2.0
        painter.drawEllipse(QRectF(cx - rx * 0.48, rect.top(), rx * 0.96, rect.height()))
        painter.drawLine(QPointF(rect.left(), cy), QPointF(rect.right(), cy))
        painter.drawLine(
            QPointF(rect.left() + rx * 0.20, rect.top() + ry * 0.55),
            QPointF(rect.right() - rx * 0.20, rect.top() + ry * 0.55),
        )
        painter.drawLine(
            QPointF(rect.left() + rx * 0.20, rect.bottom() - ry * 0.55),
            QPointF(rect.right() - rx * 0.20, rect.bottom() - ry * 0.55),
        )
    finally:
        painter.restore()


def _draw_padlock(painter: QPainter, rect: QRectF, pen: QPen, fill: QColor) -> None:
    painter.save()
    try:
        w = rect.width()
        h = rect.height()
        cx = rect.center().x()
        body_w = w * 0.64
        body_h = h * 0.46
        body = QRectF(cx - body_w / 2.0, rect.center().y() - h * 0.02, body_w, body_h)
        painter.setPen(pen)
        painter.setBrush(fill)
        painter.drawRoundedRect(body, w * 0.12, w * 0.12)
        shackle = QRectF(
            cx - body_w * 0.30,
            rect.top() + h * 0.16,
            body_w * 0.60,
            h * 0.42,
        )
        painter.setBrush(Qt.NoBrush)
        painter.setPen(pen)
        painter.drawArc(shackle, 0, 180 * 16)
        painter.drawLine(
            QPointF(shackle.left(), shackle.center().y()),
            QPointF(shackle.left(), body.top() + w * 0.03),
        )
        painter.drawLine(
            QPointF(shackle.right(), shackle.center().y()),
            QPointF(shackle.right(), body.top() + w * 0.03),
        )
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(255, 255, 255, int(fill.alpha() * 0.85) if fill.alpha() else 230))
        dot = max(1.0, w * 0.055)
        painter.drawEllipse(QPointF(cx, body.center().y() - dot * 0.4), dot, dot)
        painter.drawRoundedRect(
            QRectF(cx - dot * 0.45, body.center().y(), dot * 0.9, dot * 1.7),
            dot * 0.3,
            dot * 0.3,
        )
    finally:
        painter.restore()


_BADGE_CACHE: Dict[Tuple[str, int], QPixmap] = {}
_PIXMAP_CACHE: Dict[Tuple[str, int], QPixmap] = {}
_CACHE_LIMIT = 512
_CACHE_LOCK = threading.RLock()


def _cache_put(cache: Dict[Tuple[str, int], QPixmap], key: Tuple[str, int], value: QPixmap) -> None:
    with _CACHE_LOCK:
        if len(cache) >= _CACHE_LIMIT:
            cache.clear()
        cache[key] = value


def _badge_pixmap(color: str, glyph: str, size: int, key: Optional[str] = None) -> QPixmap:
    """Draw a rounded-square monogram/provider badge."""
    size = max(10, int(size))
    cache_key = (key or f"{color}:{glyph}", size)
    with _CACHE_LOCK:
        cached = _BADGE_CACHE.get(cache_key)
        if cached is not None and not cached.isNull():
            return cached

    pm = _blank(size)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)
        margin = max(0.5, size * 0.04)
        rect = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)
        radius = size * 0.26
        base = QColor(color)
        if not base.isValid():
            base = QColor("#5b6472")
        gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
        gradient.setColorAt(0.0, base.lighter(132))
        gradient.setColorAt(0.55, base)
        gradient.setColorAt(1.0, base.darker(128))
        painter.setPen(QPen(base.darker(155), max(0.8, size * 0.035)))
        painter.setBrush(QBrush(gradient))
        painter.drawRoundedRect(rect, radius, radius)

        # tiny top sheen line, gives a crisp icon feel without noise
        sheen = QLinearGradient(rect.topLeft(), rect.topRight())
        white = QColor(255, 255, 255, 70)
        white.setAlpha(70)
        sheen.setColorAt(0.0, QColor(255, 255, 255, 0))
        sheen.setColorAt(0.5, white)
        sheen.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.setPen(QPen(QBrush(sheen), max(1.0, size * 0.035)))
        painter.drawLine(
            QPointF(rect.left() + radius * 0.5, rect.top() + size * 0.075),
            QPointF(rect.right() - radius * 0.5, rect.top() + size * 0.075),
        )

        text = str(glyph or "?").strip() or "?"
        if text == "▶":
            # Draw a clean play triangle instead of relying on font glyphs.
            path = QPainterPath()
            cx, cy = size / 2.0, size / 2.0
            r = size * 0.23
            path.moveTo(cx - r * 0.60, cy - r)
            path.lineTo(cx + r * 0.95, cy)
            path.lineTo(cx - r * 0.60, cy + r)
            path.closeSubpath()
            painter.setPen(Qt.NoPen)
            painter.setBrush(_contrast_text(base))
            painter.drawPath(path)
        elif text == "∞":
            # Meta loop mark.
            pen = QPen(_contrast_text(base), max(1.4, size * 0.12), Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
            painter.setPen(pen)
            painter.setBrush(Qt.NoBrush)
            cx, cy = size / 2.0, size / 2.0
            w = size * 0.25
            h = size * 0.16
            path = QPainterPath()
            path.moveTo(cx - w * 0.35, cy)
            path.cubicTo(cx - w * 1.25, cy - h * 1.65, cx - w * 1.30, cy + h * 1.45, cx - w * 0.20, cy)
            path.cubicTo(cx + w * 0.55, cy - h * 1.35, cx + w * 1.40, cy - h * 1.20, cx + w * 0.35, cy)
            path.cubicTo(cx - w * 0.30, cy + h * 1.30, cx - w * 1.10, cy + h * 1.25, cx - w * 0.35, cy)
            painter.drawPath(path)
        elif text == "▲":
            path = QPainterPath()
            cx, cy = size / 2.0, size / 2.0
            r = size * 0.23
            path.moveTo(cx, cy - r)
            path.lineTo(cx + r, cy + r * 0.8)
            path.lineTo(cx - r, cy + r * 0.8)
            path.closeSubpath()
            painter.setPen(Qt.NoPen)
            painter.setBrush(_contrast_text(base))
            painter.drawPath(path)
        elif text in ("IA", "AI", "npm"):
            font = _font(size * (0.34 if len(text) >= 2 else 0.40))
            _draw_centered(painter, size / 2.0, size / 2.0, text, font, _contrast_text(base))
        else:
            font = _font(size * 0.55)
            _draw_centered(
                painter, size / 2.0, size / 2.0, text[:1].upper(), font, _contrast_text(base)
            )
    finally:
        painter.end()
    _cache_put(_BADGE_CACHE, cache_key, pm)
    return pm


def _globe_pixmap(size: int, seed: str = "", color: Optional[QColor] = None) -> QPixmap:
    size = max(10, int(size))
    cache_key = ("globe:" + (seed or "x"), size)
    with _CACHE_LOCK:
        cached = _BADGE_CACHE.get(cache_key)
        if cached is not None and not cached.isNull():
            return cached
    pm = _blank(size)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        margin = max(0.5, size * 0.04)
        rect = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)
        base = color if isinstance(color, QColor) and color.isValid() else _hue_color(seed or "globe")
        base = QColor(base)
        gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
        gradient.setColorAt(0.0, base.lighter(125))
        gradient.setColorAt(1.0, base.darker(130))
        painter.setPen(QPen(base.darker(150), max(0.8, size * 0.035)))
        painter.setBrush(QBrush(gradient))
        painter.drawRoundedRect(rect, size * 0.26, size * 0.26)
        globe_rect = rect.adjusted(size * 0.18, size * 0.18, -size * 0.18, -size * 0.18)
        pen = QPen(_contrast_text(base), max(1.1, size * 0.075), Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        _draw_globe(painter, globe_rect, pen)
    finally:
        painter.end()
    _cache_put(_BADGE_CACHE, cache_key, pm)
    return pm


def _hidden_pixmap(size: int) -> QPixmap:
    """Neutral privacy badge (never reveals the destination)."""
    size = max(10, int(size))
    cache_key = ("hidden", size)
    with _CACHE_LOCK:
        cached = _BADGE_CACHE.get(cache_key)
        if cached is not None and not cached.isNull():
            return cached
    pm = _blank(size)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        margin = max(0.5, size * 0.04)
        rect = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)
        base = QColor("#6b7280")
        gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
        gradient.setColorAt(0.0, base.lighter(126))
        gradient.setColorAt(1.0, base.darker(132))
        painter.setPen(QPen(base.darker(155), max(0.8, size * 0.035)))
        painter.setBrush(QBrush(gradient))
        painter.drawRoundedRect(rect, size * 0.26, size * 0.26)
        inner = rect.adjusted(size * 0.10, size * 0.10, -size * 0.10, -size * 0.10)
        pen = QPen(QColor("#ffffff"), max(1.1, size * 0.085), Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        _draw_padlock(painter, inner, pen, QColor(0, 0, 0, 0))
    finally:
        painter.end()
    _cache_put(_BADGE_CACHE, cache_key, pm)
    return pm


def _provider_pixmap(provider: Provider, size: int) -> QPixmap:
    size = max(10, int(size))
    cache_key = ("provider:" + provider.key, size)
    with _CACHE_LOCK:
        cached = _BADGE_CACHE.get(cache_key)
        if cached is not None and not cached.isNull():
            return cached

    for icon_name in provider.icon_names:
        try:
            path = iconfiles.find_icon_file(icon_name, size)
        except Exception:
            path = None
        if not path:
            continue
        try:
            icon = QIcon(path)
            if not icon.isNull():
                pm = icon.pixmap(size, size)
                if not pm.isNull() and pm.width() > 0:
                    _cache_put(_BADGE_CACHE, cache_key, pm)
                    return pm
        except Exception:
            continue
    return _badge_pixmap(provider.color, provider.glyph, size, key=provider.key)


def _pixmap_from_bytes(blob: bytes, size: int) -> Optional[QPixmap]:
    digest = hashlib.sha1(blob).hexdigest()
    cache_key = ("blob:" + digest, int(size))
    with _CACHE_LOCK:
        cached = _PIXMAP_CACHE.get(cache_key)
        if cached is not None and not cached.isNull():
            return cached
    try:
        from PyQt5.QtGui import QImage

        image = QImage()
        if not image.loadFromData(blob):
            return None
        if image.width() <= 0 or image.height() <= 0:
            return None
        pixmap = QPixmap.fromImage(image)
        if pixmap.isNull():
            return None
        result = pixmap.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    except Exception:
        return None
    _cache_put(_PIXMAP_CACHE, cache_key, result)
    return result


def _monogram_pixmap(seed: str, letter: str, size: int) -> QPixmap:
    color = _hue_color(seed)
    return _badge_pixmap(color.name(), letter or "?", size, key="mono:" + (seed or letter))


def destination_pixmap(
    host: str = "",
    owner: str = "",
    ptr_text: str = "",
    ip: str = "",
    size: int = 20,
    mask: bool = False,
    library: Optional[FaviconLibrary] = None,
) -> QPixmap:
    """Return a destination favicon / provider badge as a pixmap."""
    if not _has_gui_app():
        return QPixmap()
    try:
        size = max(10, int(size or 20))
    except Exception:
        size = 20
    if mask:
        return _hidden_pixmap(size)

    host_only = _normalize_host(host)
    ptr_norm = _normalize_host(ptr_text)
    lookup_host = host_only or ptr_norm
    provider = provider_for(host_only, owner, ptr_text)

    # Real favicon from local browser caches, exact host first then parents.
    lib = library if library is not None else get_library()
    if lookup_host:
        try:
            blob = lib.icon_bytes_for_host(lookup_host)
        except Exception:
            blob = None
        if blob:
            pm = _pixmap_from_bytes(blob, size)
            if pm is not None and not pm.isNull():
                return pm

    if provider is not None:
        return _provider_pixmap(provider, size)

    if lookup_host:
        return _monogram_pixmap(lookup_host, lookup_host[:1], size)
    owner_text = str(owner or "").strip()
    if owner_text:
        return _monogram_pixmap(owner_text.lower(), owner_text[:1], size)
    ip_text = str(ip or "").strip()
    if ip_text:
        return _globe_pixmap(size, seed=ip_text)
    return _globe_pixmap(size, seed="destination")


def _view_metadata(view: object) -> Tuple[str, str, str, str]:
    """Extract (host, owner, ptr_text, ip) from a ConnectionView-like object."""
    host = ""
    owner = ""
    ptr = ""
    ip = ""
    try:
        dst_host_prop = getattr(view, "dst_host", "")
        if isinstance(dst_host_prop, str):
            host = dst_host_prop
        fields = getattr(view, "fields", {}) or {}
        if not host and isinstance(fields, dict):
            host = str(fields.get("dst_host", "") or "")
        dest = getattr(view, "destination", None)
        if dest is not None:
            owner = str(getattr(dest, "owner", "") or "")
            ptr = str(getattr(dest, "ptr_text", "") or "")
            if not host:
                host = str(getattr(dest, "host", "") or "")
        if not ip:
            ip = str(getattr(view, "remote_host", "") or "")
            if isinstance(fields, dict):
                ip = ip or str(fields.get("dst_ip", "") or "")
        if not host and not owner and not ptr:
            host = str(getattr(view, "remote_host", "") or "")
    except Exception:
        pass
    return host, owner, ptr, ip


def destination_pixmap_for_view(
    view: object,
    size: int = 20,
    mask: bool = False,
    library: Optional[FaviconLibrary] = None,
) -> QPixmap:
    host, owner, ptr, ip = _view_metadata(view)
    return destination_pixmap(
        host=host,
        owner=owner,
        ptr_text=ptr,
        ip=ip,
        size=size,
        mask=mask,
        library=library,
    )


def destination_pixmap_for_connection(
    connection: object,
    controller: object = None,
    size: int = 20,
    mask: bool = False,
    library: Optional[FaviconLibrary] = None,
) -> QPixmap:
    """Icon for a frozen AskRule connection protobuf (pending card/dialog)."""
    if not _has_gui_app():
        return QPixmap()
    try:
        size = max(10, int(size or 20))
    except Exception:
        size = 20
    if mask:
        return _hidden_pixmap(size)
    host = str(getattr(connection, "dst_host", "") or "")
    ip = str(getattr(connection, "dst_ip", "") or "")
    owner = ""
    ptr = ""
    if controller is not None:
        try:
            resolver = getattr(controller, "resolver", None)
            if resolver is not None:
                dest = resolver.lookup(ip) if ip else None
                if dest is not None:
                    owner = str(getattr(dest, "owner", "") or "")
                    ptr = str(getattr(dest, "ptr_text", "") or "")
                    if not host:
                        host = str(getattr(dest, "host", "") or "")
        except Exception:
            pass
    return destination_pixmap(
        host=host,
        owner=owner,
        ptr_text=ptr,
        ip=ip,
        size=size,
        mask=mask,
        library=library,
    )


def _ring_color() -> QColor:
    try:
        from . import theme

        info = theme.chrome()
        qc = QColor(info.get("surface", "#ffffff"))
        if qc.isValid():
            return qc
    except Exception:
        pass
    try:
        from PyQt5.QtGui import QPalette

        app = QGuiApplication.instance()
        if app is not None:
            return app.palette().color(QPalette.Base)
    except Exception:
        pass
    return QColor("#ffffff")


def compose_badge_pixmap(
    base: QPixmap,
    badge: QPixmap,
    size: int = 34,
) -> QPixmap:
    """Overlay a small destination favicon badge on an app pixmap."""
    if not _has_gui_app():
        return QPixmap()
    try:
        size = max(16, int(size or 34))
    except Exception:
        size = 34
    if base is None or base.isNull() or base.width() <= 0:
        base = _monogram_pixmap("app", "?", size)
    if base.width() != size or base.height() != size:
        base = base.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    if badge is None or badge.isNull() or badge.width() <= 0:
        return base
    badge_size = max(11, int(round(size * 0.56)))
    if badge.width() != badge_size or badge.height() != badge_size:
        badge = badge.scaled(
            badge_size, badge_size, Qt.KeepAspectRatio, Qt.SmoothTransformation
        )
    try:
        result = QPixmap(size, size)
        result.fill(Qt.transparent)
        painter = QPainter(result)
        try:
            painter.setRenderHint(QPainter.Antialiasing, True)
            painter.setRenderHint(QPainter.SmoothPixmapTransform, True)
            painter.drawPixmap(0, 0, base)
            bx = size - badge_size
            by = size - badge_size
            ring = _ring_color()
            ring_pen = QPen(ring, max(1.2, size * 0.045))
            ring_pen.setJoinStyle(Qt.RoundJoin)
            painter.setPen(ring_pen)
            painter.setBrush(QBrush(ring))
            # Rounded backing separates the badge cleanly from the app icon.
            painter.drawRoundedRect(
                QRectF(bx - 1.2, by - 1.2, badge_size + 2.4, badge_size + 2.4),
                badge_size * 0.32,
                badge_size * 0.32,
            )
            painter.setPen(Qt.NoPen)
            painter.setBrush(Qt.NoBrush)
            painter.drawPixmap(bx, by, badge)
        finally:
            painter.end()
        return result
    except Exception:
        return base


def app_badge_pixmap(
    app_icon: QIcon,
    view: object = None,
    size: int = 34,
    mask: bool = False,
    *,
    host: str = "",
    owner: str = "",
    ptr_text: str = "",
    ip: str = "",
    badge: Optional[QPixmap] = None,
    library: Optional[FaviconLibrary] = None,
) -> QPixmap:
    """Compose an app icon with a small destination favicon badge overlay."""
    if not _has_gui_app():
        return QPixmap()
    try:
        size = max(16, int(size or 34))
    except Exception:
        size = 34
    base = QPixmap()
    try:
        if app_icon is not None and not app_icon.isNull():
            base = app_icon.pixmap(size, size)
    except Exception:
        base = QPixmap()
    if base.isNull() or base.width() <= 0:
        base = _monogram_pixmap("app", "?", size)

    badge_size = max(11, int(round(size * 0.56)))
    if badge is None:
        if view is not None:
            badge = destination_pixmap_for_view(view, badge_size, mask, library)
        else:
            badge = destination_pixmap(
                host=host,
                owner=owner,
                ptr_text=ptr_text,
                ip=ip,
                size=badge_size,
                mask=mask,
                library=library,
            )
    return compose_badge_pixmap(base, badge, size)


def app_badge_for_view(
    app_icon: QIcon,
    view: object,
    size: int = 34,
    mask: bool = False,
    library: Optional[FaviconLibrary] = None,
) -> QPixmap:
    return app_badge_pixmap(app_icon, view, size=size, mask=mask, library=library)
