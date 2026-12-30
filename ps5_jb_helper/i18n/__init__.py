"""i18n module for PS5 Jailbreak Helper."""
import json
from pathlib import Path
from typing import Dict, Any


class I18n:
    """Internationalization manager (English only)."""

    def __init__(self, base_path: Path, default_lang: str = "en"):
        self.base_path = base_path
        self.lang = default_lang
        self._strings: Dict[str, Any] = {}
        self._load(self.lang)

    def _load(self, lang: str) -> None:
        """Load strings for a language, trying multiple paths (dev + frozen)."""
        import sys as _sys

        candidates: list[Path] = []

        # Dev tree: <repo>/ps5_jb_helper/i18n/<lang>.json (base_path) then en.json fallback.
        candidates.append(self.base_path / f"{lang}.json")
        candidates.append(self.base_path / "en.json")

        # Frozen onefile: Nuitka bundles i18n dir under _MEIPASS at the same
        # relative layout. Try every plausible anchor so en.json always resolves.
        if getattr(_sys, "frozen", False):
            meipass = getattr(_sys, "_MEIPASS", None)
            if meipass:
                meipass = Path(meipass)
                candidates.extend([
                    meipass / f"{lang}.json",
                    meipass / "en.json",
                    meipass / self.base_path.name / f"{lang}.json",
                    meipass / self.base_path.name / "en.json",
                    meipass / "ps5_jb_helper" / "i18n" / f"{lang}.json",
                    meipass / "ps5_jb_helper" / "i18n" / "en.json",
                    meipass / "i18n" / f"{lang}.json",
                    meipass / "i18n" / "en.json",
                    Path(_sys.executable).parent / f"{lang}.json",
                    Path(_sys.executable).parent / "en.json",
                    Path(_sys.executable).parent / "ps5_jb_helper" / "i18n" / f"{lang}.json",
                    Path(_sys.executable).parent / "ps5_jb_helper" / "i18n" / "en.json",
                ])

        last_err: Optional[Exception] = None
        for candidate in candidates:
            if candidate.is_file():
                try:
                    with candidate.open("r", encoding="utf-8") as f:
                        self._strings = json.load(f)
                    return
                except Exception as e:  # noqa: BLE001
                    last_err = e
                    continue
        if last_err is not None:
            raise last_err
        self._strings = {}

    def t(self, key: str, **kwargs: Any) -> str:
        """Translate a key with optional formatting."""
        s = self._strings.get(key, key)
        if kwargs:
            try:
                return s.format(**kwargs)
            except (KeyError, ValueError):
                return s
        return s

    def get_all(self) -> Dict[str, Any]:
        """Get all strings for current language."""
        return self._strings.copy()


def create_i18n(base_path: Path, lang: str = "en") -> I18n:
    """Factory function to create I18n instance."""
    return I18n(base_path, lang)