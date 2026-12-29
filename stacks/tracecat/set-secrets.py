"""Saves the two secrets of workflow 3 in Tracecat, using Tracecat's own code.

Run by lab.sh inside the tc-api container. Values come from the environment and
are never printed. Every workspace gets the secrets (the lab has only one).
"""
import asyncio
import os

from sqlmodel import select

from tracecat.db.engine import get_async_session_context_manager
from tracecat.db.schemas import Secret, Workspace
from tracecat.secrets.encryption import decrypt_keyvalues, encrypt_keyvalues
from tracecat.secrets.models import SecretKeyValue

KEY = os.environ["TRACECAT__DB_ENCRYPTION_KEY"]
WANTED = {
    "thehive": ("api_key", os.environ["LAB_THEHIVE_KEY"]),
    "wazuh": ("password", os.environ["LAB_WAZUH_PASSWORD"]),
}


async def main():
    async with get_async_session_context_manager() as session:
        workspaces = (await session.exec(select(Workspace))).all()
        if not workspaces:
            raise SystemExit("No workspace yet: open Tracecat and create your account first.")
        for workspace in workspaces:
            for name, (key, value) in WANTED.items():
                keys = encrypt_keyvalues([SecretKeyValue(key=key, value=value)], key=KEY)
                saved = (await session.exec(select(Secret).where(
                    Secret.owner_id == workspace.id, Secret.name == name,
                    Secret.environment == "default"))).first()
                if saved is None:
                    session.add(Secret(owner_id=workspace.id, name=name, type="custom",
                                       encrypted_keys=keys, environment="default", tags=None))
                    print(f"{name}: created")
                    continue
                old = {k.key: k.value.get_secret_value() for k in decrypt_keyvalues(saved.encrypted_keys, key=KEY)}
                if old == {key: value}:
                    print(f"{name}: already correct")
                    continue
                saved.encrypted_keys = keys
                session.add(saved)
                why = f"the value had {len(old[key])} characters instead of {len(value)}" if key in old else f"the key was not named {key}"
                print(f"{name}: corrected ({why})" if old.get(key, "") == "" or len(old[key]) != len(value)
                      else f"{name}: corrected (the value was different)")
        await session.commit()


asyncio.run(main())
