"""Small JSON state files that survive a crash and never fail silently.

Two rules, learned the hard way:

* **Write atomically.** A plain ``write_text`` that is interrupted (power cut,
  service restart) leaves half a file behind.
* **A file that cannot be read is not an empty file.** Treating it as empty
  means the next save overwrites whatever was there. A damaged file is moved
  aside as ``<name>.corrupt`` and reported, so it can still be recovered.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


def read_json(path: Path | str, default: Any) -> Any:
    """Return the parsed content of ``path``, or ``default`` when it is missing.

    When ``default`` is a list or a dict the content must be of the same type.
    Anything else on disk counts as damage: the file is kept as
    ``<name>.corrupt`` and ``default`` is returned.
    """
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default
    try:
        data = json.loads(text)
        if isinstance(default, (list, dict)) and not isinstance(data, type(default)):
            raise ValueError(f"expected a {type(default).__name__}, "
                             f"found a {type(data).__name__}")
    except ValueError as e:
        aside = path.with_name(path.name + ".corrupt")
        try:
            os.replace(path, aside)
            log.error("%s is damaged (%s); kept as %s, starting empty",
                      path, e, aside.name)
        except OSError as move_error:
            log.error("%s is damaged (%s) and could not be moved aside: %s",
                      path, e, move_error)
        return default
    return data


def write_json(path: Path | str, data: Any, *, mode: int | None = None,
               indent: int | None = 2) -> None:
    """Write ``data`` to ``path`` so a reader sees the old or the new file, never half.

    ``mode`` (e.g. ``0o600``) is set on the new file before it replaces the old
    one, so the content is never readable with wider permissions.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    text = json.dumps(data, indent=indent, ensure_ascii=False)
    if mode is None:
        tmp.write_text(text, encoding="utf-8")
    else:
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8"))
        try:
            os.chmod(tmp, mode)           # exactly ``mode``, whatever the umask did
        except OSError as e:              # e.g. a filesystem without permissions
            log.warning("could not set mode %o on %s: %s", mode, path, e)
    os.replace(tmp, path)
