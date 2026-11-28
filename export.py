#!/usr/bin/env python3
"""
A simple pass to keepass export script.

This script creates a new keepass store containing parts of or a complete
PASS(1) storage.
To detect the path of the password storage, it relies on the environment
variable PASSWORD_STORE_DIR (if set).
"""

import datetime
import os
import subprocess
import sys

from pykeepass import PyKeePass, create_database
from pykeepass.group import Group

KEEPASS_PATH = os.path.join(
    os.getcwd(),
    'out-{}.kdbx'.format(datetime.datetime.now().strftime('%Y%m%d-%H%M%S')),
)
KEEPASS_PW = 'Keepass'
EXPORT_PASSWORDS = ()

# Standard KeePass entry fields that should not be passed to set_custom_property
RESERVED_KEYS = {'Title', 'UserName', 'Password', 'URL', 'Notes'}

# Optional mapping of lowercase pass keys -> standard KeePass entry fields
STANDARD_FIELD_MAP = {
    'username': 'username',
    'user': 'username',
    'login': 'username',
    'url': 'url',
    'website': 'url',
}


def export_passwords():
    """Export the passwords."""
    if os.path.isfile(KEEPASS_PATH) and '-f' not in sys.argv:
        print('Out file exists and -f not used.')
        sys.exit(1)

    pass_base_path = _get_pass_base_path()
    db = create_database(
        KEEPASS_PATH, password=_get_first_line(_read_pass_entry(KEEPASS_PW))
    )
    known_groups = {
        '': db.add_group(db.root_group, 'PASS(1)'),
    }

    entries = (
        _discover_pass_entries(pass_base_path)
        if not EXPORT_PASSWORDS
        else [
            _remove_leading_slash(p.replace(pass_base_path, '', 1)).removesuffix('.gpg')
            for p in EXPORT_PASSWORDS
        ]
    )

    for pass_path in entries:
        raw_content = _read_pass_entry(pass_path)
        entry_name = os.path.basename(pass_path)
        parsed = _parse_pass_content(raw_content, default_username=entry_name)
        group = _get_group(db, known_groups, pass_path)

        entry = db.add_entry(
            destination_group=group,
            title=entry_name,
            username=parsed['username'],
            password=parsed['password'],
            url=parsed['url'] or pass_path.split('/')[0],
            notes=parsed['notes'] or None,
        )

        for attr_key, attr_value in parsed['attributes'].items():
            if attr_key in RESERVED_KEYS:
                continue
            entry.set_custom_property(attr_key, attr_value, protect=True)

    db.save()
    if '--print-output-only' not in sys.argv:
        print('Export successful. Output is:')
    print(KEEPASS_PATH)


def _parse_pass_content(content: str, default_username: str) -> dict:
    """Parse a decrypted pass entry into password, standard fields, notes, and custom attributes."""
    lines = content.splitlines()
    password = lines[0] if lines else ''
    username = default_username
    url = ''
    attributes: dict[str, str] = {}
    note_lines: list[str] = []

    for line in lines[1:]:
        if ':' in line:
            key, value = line.split(':', 1)
            key_clean = key.strip()
            value_clean = value.strip()
            mapped = STANDARD_FIELD_MAP.get(key_clean.lower())
            if mapped == 'username' and value_clean:
                username = value_clean
            elif mapped == 'url' and value_clean:
                url = value_clean
            elif key_clean:
                attributes[key_clean] = value_clean
                continue
        note_lines.append(line)

    return {
        'password': password,
        'username': username,
        'url': url,
        'notes': '\n'.join(note_lines).strip(),
        'attributes': attributes,
    }


def _discover_pass_entries(pass_base_path: str) -> list[str]:
    """Return relative pass entry names (without .gpg) under pass_base_path."""
    entries = []
    for root, dirs, files in os.walk(pass_base_path):
        dirs[:] = [d for d in dirs if not d.startswith('.')]
        for filename in sorted(files):
            if filename.startswith('.') or not filename.endswith('.gpg'):
                continue
            full_path = os.path.join(root, filename)
            rel_path = os.path.relpath(full_path, pass_base_path)
            entries.append(rel_path[:-4].replace(os.sep, '/'))
    return entries


def _get_group(db: PyKeePass, known_groups: dict, pass_path: str) -> Group:
    """Get or create a group by a pass path."""
    pass_paths = pass_path.split('/')[:-1]
    full_path = ''
    parent = known_groups['']
    for subpath in pass_paths:
        full_path += '/' + subpath
        if full_path not in known_groups:
            known_groups[full_path] = db.add_group(parent, subpath)
        parent = known_groups[full_path]
    return known_groups[full_path]


def _read_pass_entry(pass_path: str) -> str:
    """Decrypt and return raw text for a pass entry."""
    return subprocess.check_output(['pass', pass_path]).decode()


def _get_first_line(content: str) -> str:
    """Return the first line of content, or an empty string."""
    lines = content.splitlines()
    return lines[0] if lines else ''


def _get_pass_base_path() -> str:
    """Get the path of the password store."""
    return os.environ.get('PASSWORD_STORE_DIR', os.path.expanduser('~/.password-store'))


def _remove_leading_slash(string: str) -> str:
    """Remove a leading slash (if any)."""
    return string.lstrip('/')


if __name__ == '__main__':
    export_passwords()
