"""Authentification MSAL par fenêtre navigateur, permissions déléguées.

Connexion interactive : acquire_token_interactive ouvre la page Microsoft dans
le navigateur du poste et attend le retour sur http://localhost (un petit
serveur local lancé par MSAL). Au premier passage dans un tenant, la page
« Autorisations demandées » crée le service principal de l'application et un
consentement délégué : la case « Consentir au nom de votre organisation » doit
rester décochée pour que ce consentement ne vaille que pour ce compte. On
obtient un jeton d'accès (1 h environ) et un jeton de rafraîchissement, gardés
dans le cache MSAL.

Ensuite, acquire_token_silent renvoie le jeton en cache ou le rafraîchit sans
interaction. Le même jeton de rafraîchissement sert à demander en silence un
jeton Exchange Online : cela ne réussit que si le tenant avait déjà consenti
Exchange pour cette application, et ne crée rien.

Une seule tentative interactive par collecte : si elle échoue, l'échec est
retenu et les appels suivants lèvent AuthError sans rouvrir de fenêtre.

Le cache ne garde qu'un compte. Son tenant est retenu dans token_tenant.bin :
identifiant de tenant (claim tid) et domaines de dossier pour lesquels la
connexion a eu lieu. Un dossier d'un autre domaine purge le cache.
Les deux fichiers sont chiffrés par DPAPI (CryptProtectData) : seul le même
compte Windows sur le même poste peut les relire. Ils vivent dans
%LOCALAPPDATA%\\m365-investigator\\, jamais dans le dossier d'enquête ni le dépôt.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
import sys
import threading
from collections.abc import Callable
from datetime import datetime
from functools import wraps
from pathlib import Path

import msal

from . import sources as sources_mod
from .stopping import StopSignal
from .config import GRAPH_CLI_CLIENT_ID
from .timeutil import to_iso, utcnow

# Ajoutés par MSAL à toute connexion ; MSAL refuse qu'on les passe soi-même.
RESERVED_SCOPES = ["openid", "profile", "offline_access"]
INTERACTIVE_TIMEOUT_S = 600

CONSENT_NOTE = (
    "Le consentement donné à l'application reste dans le tenant. Il apparaît dans "
    "Entra › Applications d'entreprise › Microsoft Graph Command Line Tools › Autorisations. "
    "Un consentement limité à un compte ne se révoque pas dans le portail. Pour le révoquer : "
    "DELETE https://graph.microsoft.com/v1.0/oAuth2PermissionGrants/{id}, à lancer soi-même ; "
    "l'outil ne le fait jamais."
)


def cache_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "m365-investigator"


def cache_file() -> Path:
    return cache_dir() / "token_cache.bin"


def tenant_file() -> Path:
    return cache_dir() / "token_tenant.bin"


# --- DPAPI ---------------------------------------------------------------

class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> tuple[_DataBlob, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _dpapi(data: bytes, protect: bool) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("DPAPI n'existe que sous Windows")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in, _keep = _blob(data)
    blob_out = _DataBlob()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_protect(data: bytes) -> bytes:
    return _dpapi(data, True)


def dpapi_unprotect(data: bytes) -> bytes:
    return _dpapi(data, False)


# --- Cache MSAL chiffré --------------------------------------------------

def load_cache(path: Path | None = None) -> msal.SerializableTokenCache:
    path = path or cache_file()
    cache = msal.SerializableTokenCache()
    if path.exists():
        cache.deserialize(dpapi_unprotect(path.read_bytes()).decode("utf-8"))
    return cache


def save_cache(cache: msal.SerializableTokenCache, path: Path | None = None) -> None:
    if not cache.has_state_changed:
        return
    _write_protected(path or cache_file(), cache.serialize().encode("utf-8"))


def load_tenant(path: Path | None = None) -> dict | None:
    """Tenant du compte en cache : {"tenant_id": …, "domains": […]}, ou None."""
    path = path or tenant_file()
    if not path.exists():
        return None
    try:
        return json.loads(dpapi_unprotect(path.read_bytes()).decode("utf-8"))
    except (OSError, ValueError):
        return None


def save_tenant(record: dict, path: Path | None = None) -> None:
    _write_protected(path or tenant_file(), json.dumps(record).encode("utf-8"))


def _write_protected(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(dpapi_protect(data))
    os.replace(tmp, path)


def logout() -> bool:
    """Purge le cache de jetons et le tenant retenu. Retourne True si un cache existait."""
    existed = cache_file().exists()
    cache_file().unlink(missing_ok=True)
    tenant_file().unlink(missing_ok=True)
    return existed


def scopes_from_token(token: str | None) -> list[str] | None:
    """Claim scp d'un jeton d'accès, lue sans vérifier la signature (affichage seul)."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        scp = claims.get("scp")
        return scp.split() if isinstance(scp, str) else None
    except (AttributeError, IndexError, ValueError):
        return None


def missing_scopes(token: str | None) -> list[str]:
    """Permissions de graph_scopes absentes de la claim scp ; [] si la claim est illisible."""
    granted = scopes_from_token(token)
    if granted is None:
        return []
    have = {s.lower() for s in granted}
    return [s for s in sources_mod.graph_scopes() if s.lower() not in have]


def _default_app_factory(client_id: str, authority: str, token_cache) -> msal.PublicClientApplication:
    return msal.PublicClientApplication(client_id, authority=authority, token_cache=token_cache)


class AuthError(Exception):
    pass


def _one_at_a_time(ask):
    """Une demande de jeton à la fois : MSAL ne garantit rien quand plusieurs lectures en demandent un ensemble, et une fenêtre ouverte vaut
    pour toutes."""
    @wraps(ask)
    def asked(self, *args):
        with self._guard:
            return ask(self, *args)
    return asked


class Authenticator:
    """Jetons Graph et Exchange d'une collecte.

    app_factory(client_id, authority, token_cache) remplace MSAL dans les tests.
    """

    def __init__(
        self,
        client_id: str | None = None,
        on_message: Callable[[str], None] = print,
        cache_path: Path | None = None,
        tenant_path: Path | None = None,
        app_factory: Callable[..., object] | None = None,
        clock: Callable[[], datetime] = utcnow,
    ):
        self.client_id = client_id or GRAPH_CLI_CLIENT_ID
        self.on_message = on_message
        self._cache_path = cache_path or cache_file()
        self._tenant_path = tenant_path or tenant_file()
        self._factory = app_factory or _default_app_factory
        self._clock = clock
        self._cache = None
        self._app = None
        self.tenant: str | None = None
        self.account: str | None = None
        self.account_object_id: str | None = None
        self.interactive_login_utc: str | None = None
        self.granted_scopes: list[str] | None = None
        self.login_error: str | None = None
        self._attempted = False
        self._guard = threading.RLock()
        self.stop = StopSignal()  # celui de la tâche : dit que la fenêtre est ouverte

    # --- tenant -------------------------------------------------------------
    @_one_at_a_time
    def needs_interactive(self, tenant: str) -> bool:
        """True si la collecte devra ouvrir la fenêtre de connexion.

        Lie l'authentificateur au tenant du dossier. Si le cache appartient à un
        autre tenant, ou à un tenant inconnu, il est purgé et un message le dit.
        """
        if self._app is None or self.tenant != tenant:
            self.tenant = tenant
            self._cache = load_cache(self._cache_path)
            self._app = self._new_app()
        if self._attempted:
            return False  # la seule tentative de cette collecte a déjà eu lieu
        accounts = self._app.get_accounts()
        if accounts and not self._cache_matches(tenant, accounts):
            for account in accounts:
                self._app.remove_account(account)
            self._cache_path.unlink(missing_ok=True)
            self._tenant_path.unlink(missing_ok=True)
            self._cache = msal.SerializableTokenCache()
            self._app = self._new_app()
            self.on_message(
                f"Le cache de jetons appartient à un autre tenant que celui du dossier ({tenant}) : "
                "il a été purgé. Une nouvelle connexion est nécessaire."
            )
        result = self._silent(sources_mod.graph_scopes())
        if result is None:
            return True
        missing = missing_scopes(result["access_token"])
        if missing:
            # Consentement donné par une version antérieure : sans nouvelle connexion,
            # les sources qui demandent ces permissions finiraient en 403.
            self.on_message("Le jeton en cache n'a pas ces permissions : " + ", ".join(missing)
                            + ". Une nouvelle connexion est nécessaire pour les accorder.")
            return True
        return False

    def _new_app(self):
        return self._factory(self.client_id, f"https://login.microsoftonline.com/{self.tenant}", self._cache)

    def _cache_matches(self, tenant: str, accounts: list[dict]) -> bool:
        # Le dossier stocke un domaine, MSAL un identifiant de tenant : on compare
        # le domaine aux domaines retenus, puis le tid retenu au realm des comptes.
        record = load_tenant(self._tenant_path)
        if not record or tenant.lower() not in record.get("domains", []):
            return False
        return all(a.get("realm") == record.get("tenant_id") for a in accounts)

    # --- jetons -------------------------------------------------------------
    def _silent(self, scopes: list[str]) -> dict | None:
        for account in self._app.get_accounts():
            result = self._app.acquire_token_silent(scopes, account=account)
            if result and "access_token" in result:
                claims = result.get("id_token_claims") or {}
                self.account = claims.get("preferred_username") or account.get("username") or None
                self.account_object_id = claims.get("oid") or self.account_object_id
                return result
        return None

    @_one_at_a_time
    def graph_token(self) -> str:
        if self._app is None:
            raise AuthError("authentificateur non lié à un tenant (needs_interactive non appelé)")
        if self.login_error:
            raise AuthError(self.login_error)
        result = self._silent(sources_mod.graph_scopes())
        if result is None:
            if self._attempted:
                raise AuthError("jeton Graph indisponible en silence après la connexion de cette collecte")
            result = self._interactive()
        elif not self._attempted and missing_scopes(result["access_token"]):
            # Permissions manquantes : une connexion pour les accorder. Après elle,
            # on continue avec ce que le jeton porte (une seule tentative).
            result = self._interactive()
        save_cache(self._cache, self._cache_path)
        self.granted_scopes = scopes_from_token(result["access_token"])
        return result["access_token"]

    def _interactive(self) -> dict:
        self._attempted = True
        self.on_message(
            "Connexion : la page Microsoft s'ouvre dans le navigateur de ce poste (10 minutes au plus). "
            "Si l'écran « Autorisations demandées » s'affiche, laissez décochée la case "
            "« Consentir au nom de votre organisation »."
        )
        started = self._clock()
        try:
            with self.stop.during_login():
                result = self._app.acquire_token_interactive(
                    sources_mod.graph_scopes(), prompt="select_account", timeout=INTERACTIVE_TIMEOUT_S,
                )
        except Exception as exc:  # navigateur absent, port local occupé…
            result = {"error": type(exc).__name__, "error_description": str(exc)}
        if not result or "access_token" not in result:
            result = result or {}
            detail = result.get("error_description") or result.get("error") or "délai dépassé ou fenêtre fermée"
            self.login_error = f"Connexion interactive en échec : {detail}"
            self.on_message(self.login_error)
            raise AuthError(self.login_error)
        claims = result.get("id_token_claims") or {}
        self.account = claims.get("preferred_username") or None
        self.account_object_id = claims.get("oid") or None
        # Heure d'ouverture de la fenêtre : le consentement a lieu pendant la
        # connexion, donc avant le retour d'acquire_token_interactive.
        self.interactive_login_utc = to_iso(started)
        domains = {self.tenant.lower()}
        record = load_tenant(self._tenant_path)
        if record and record.get("tenant_id") == claims.get("tid"):
            domains |= set(record.get("domains", []))
        save_tenant({"tenant_id": claims.get("tid"), "domains": sorted(domains)}, self._tenant_path)
        return result

    @_one_at_a_time
    def exo_token(self) -> str | None:
        """Jeton Exchange Online obtenu en silence, ou None : jamais d'autorisation demandée."""
        if self._app is None or self.login_error:
            return None
        scope = sources_mod.load_sources()["auth"]["exo_scope"]
        try:
            result = self._silent([scope])
        except Exception:
            return None
        if result is None:
            return None
        save_cache(self._cache, self._cache_path)
        return result["access_token"]

    # --- trace --------------------------------------------------------------
    def requested_scopes(self) -> list[str]:
        return sources_mod.graph_scopes() + RESERVED_SCOPES

    def auth_info(self) -> dict:
        """Objet « auth » de collection.json. Le jeton lui-même n'y figure jamais."""
        return {
            "client_id": self.client_id,
            "account": self.account,
            "account_object_id": self.account_object_id,
            "interactive_login_utc": self.interactive_login_utc,
            "requested_scopes": self.requested_scopes(),
            "granted_scopes": self.granted_scopes,
            "consent_note": CONSENT_NOTE,
        }
