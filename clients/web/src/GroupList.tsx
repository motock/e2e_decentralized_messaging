import React, { useEffect, useState } from 'react';
import {
    MAX_GROUPS,
    MAX_GROUP_NAME_LENGTH,
    addGroup,
    loadGroupIndex,
    setActiveGroup,
    validatedGroupName,
    type GroupIndex,
} from './group_store';
import type { StorageGate } from './storage';
import './GroupList.css';

/**
 * The groups this client holds: which one is open, switching between them,
 * and naming a new one.
 *
 * The list is the stored group index and nothing else. Opening or adding a
 * group stores the change first and tells the parent only after the store
 * accepted it, so what is shown as open is always what a reload would open.
 * Reading the list tells the parent nothing: only the user's own choice does.
 */
export interface GroupListProps {
    /** An opened storage gate. */
    gate: StorageGate;
    /** Called with a group's ID once the user has opened or added it and the store holds that. */
    onGroupOpened: (groupId: string) => void;
    /** Change this value to make the list read the stored index again. */
    refreshToken?: number;
}

export const GroupList: React.FC<GroupListProps> = ({ gate, onGroupOpened, refreshToken = 0 }) => {
    const [index, setIndex] = useState<GroupIndex | null>(null);
    const [name, setName] = useState('');
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);

    const opened = (next: GroupIndex) => {
        setIndex(next);
        if (next.activeId !== null) onGroupOpened(next.activeId);
    };

    useEffect(() => {
        let cancelled = false;
        loadGroupIndex(gate).then(
            (loaded) => {
                if (!cancelled) setIndex(loaded);
            },
            () => {
                if (!cancelled) setError('Your groups could not be read from this browser');
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gate, refreshToken]);

    const openGroup = async (groupId: string) => {
        if (busy || index === null || index.activeId === groupId) return;
        setBusy(true);
        setError('');
        try {
            opened(await setActiveGroup(gate, groupId));
        } catch {
            setError('That group could not be opened');
        } finally {
            setBusy(false);
        }
    };

    const createGroup = async (event: React.FormEvent) => {
        event.preventDefault();
        if (busy || index === null) return;
        let validName: string;
        try {
            validName = validatedGroupName(name);
        } catch {
            setError(`Enter a name of 1 to ${MAX_GROUP_NAME_LENGTH} characters, without invisible characters`);
            return;
        }
        if (index.groups.length >= MAX_GROUPS) {
            setError(`You can hold at most ${MAX_GROUPS} groups`);
            return;
        }
        setBusy(true);
        setError('');
        try {
            opened((await addGroup(gate, validName)).index);
            setName('');
        } catch {
            setError('The group could not be saved');
        } finally {
            setBusy(false);
        }
    };

    return (
        <nav className="group-list" aria-label="Groups">
            {index !== null && index.groups.length === 0 && (
                <p className="group-list-empty">No groups yet. Name one to start.</p>
            )}
            {index !== null && index.groups.length > 0 && (
                <ul className="group-list-items">
                    {index.groups.map((group) => (
                        <li key={group.id}>
                            <button
                                type="button"
                                className="group-list-item"
                                // Named apart from the app's own "Group" tab, so a group
                                // that is itself called "Group" is not mistaken for it.
                                aria-label={`Open group ${group.name}`}
                                aria-current={group.id === index.activeId ? 'true' : undefined}
                                disabled={busy}
                                onClick={() => void openGroup(group.id)}
                            >
                                {group.name}
                            </button>
                        </li>
                    ))}
                </ul>
            )}
            <form className="group-list-add" onSubmit={(event) => void createGroup(event)}>
                <input
                    className="group-input"
                    aria-label="Group name"
                    placeholder="Name a new group"
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                />
                <button type="submit" className="group-list-add-button" disabled={busy || index === null}>
                    Add group
                </button>
            </form>
            {error && (
                <p className="group-list-error" role="alert">
                    {error}
                </p>
            )}
        </nav>
    );
};
