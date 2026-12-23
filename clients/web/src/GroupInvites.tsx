import React, { useEffect, useState } from 'react';
import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import type { GroupControlTransport } from './group_control_send';
import { declineInvite, joinInvitedGroup, type AnswerOutcome } from './group_invite_answer';
import { loadInviteState, type PendingInvite } from './group_invites';
import type { StorageGate } from './storage';
import './GroupInvites.css';

/**
 * The invitations to groups this client is holding, each with Join and
 * Decline.
 *
 * An invitation is shown whether or not its sender has been verified, and says
 * which: the user decides. Who it is from is the full recipient ID, because
 * that is what a safety number is checked against. Nothing is shown when no
 * invitation is waiting.
 */
export interface GroupInvitesProps {
    /** An opened storage gate. */
    gate: StorageGate;
    identity: InstanceType<typeof IdentityHandle>;
    /** This client's own recipient ID. */
    selfRecipientId: string;
    /** A connection whose envelopes are delivered as direct messages. */
    transport: GroupControlTransport;
    /** Called with the group's ID once the user has joined it and the store holds it. */
    onJoined: (groupId: string) => void;
    /** Change this value to make the list read the stored invitations again. */
    refreshToken?: number;
}

interface ShownInvite extends PendingInvite {
    isCreatorVerified: boolean;
}

/** True when the user marked the conversation with `recipientId` verified, for the key that ID is. */
async function isVerified(gate: StorageGate, recipientId: string): Promise<boolean> {
    const record = (await gate.get('identity', `safety-number:${recipientId}`)) as {
        verified?: unknown;
        remoteKeyBase64?: unknown;
    } | null;
    return record !== null && record.verified === true && record.remoteKeyBase64 === recipientId;
}

async function loadShownInvites(gate: StorageGate): Promise<ShownInvite[]> {
    const { pending } = await loadInviteState(gate);
    return Promise.all(
        pending.map(async (invite) => ({
            ...invite,
            // A verification that cannot be read counts as not verified.
            isCreatorVerified: await isVerified(gate, invite.creatorId).catch(() => false),
        })),
    );
}

export const GroupInvites: React.FC<GroupInvitesProps> = ({
    gate,
    identity,
    selfRecipientId,
    transport,
    onJoined,
    refreshToken = 0,
}) => {
    const [invites, setInvites] = useState<ShownInvite[]>([]);
    const [busy, setBusy] = useState(false);
    const [notice, setNotice] = useState('');
    const [error, setError] = useState('');
    const [answered, setAnswered] = useState(0);

    useEffect(() => {
        let cancelled = false;
        loadShownInvites(gate).then(
            (loaded) => {
                if (!cancelled) setInvites(loaded);
            },
            () => {
                if (!cancelled) setError('Your invitations could not be read from this browser');
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gate, refreshToken, answered]);

    const answer = async (invite: ShownInvite, kind: 'join' | 'decline') => {
        if (busy) return;
        setBusy(true);
        setNotice('');
        setError('');
        const args = { gate, identity, selfRecipientId, groupId: invite.groupId, inviteId: invite.inviteId, transport };
        try {
            let outcome: AnswerOutcome;
            if (kind === 'join') {
                outcome = await joinInvitedGroup(args);
                onJoined(invite.groupId);
            } else {
                outcome = await declineInvite(args);
            }
            if (outcome === 'not-told') {
                setNotice(
                    kind === 'join'
                        ? `You joined ${invite.name}, but the person who invited you could not be told.`
                        : `You declined ${invite.name}, but the person who invited you could not be told.`,
                );
            }
        } catch {
            setError(
                kind === 'join'
                    ? `${invite.name} could not be joined. The invitation is still here.`
                    : `${invite.name} could not be declined. The invitation is still here.`,
            );
        } finally {
            setBusy(false);
            setAnswered((count) => count + 1);
        }
    };

    if (invites.length === 0 && !notice && !error) return null;

    return (
        <section className="group-invites" aria-label="Group invitations">
            {invites.length > 0 && (
                <ul className="group-invites-items">
                    {invites.map((invite) => (
                        <li key={`${invite.groupId}:${invite.inviteId}`} className="group-invite">
                            <div className="group-invite-about">
                                <p className="group-invite-name">{invite.name}</p>
                                <p className="group-invite-from">
                                    Invited by <code>{invite.creatorId}</code>
                                </p>
                                <p className="group-invite-meta">
                                    {invite.isCreatorVerified
                                        ? 'You have verified this person.'
                                        : 'You have not verified this person.'}{' '}
                                    {invite.members.length} people in the group.
                                </p>
                            </div>
                            <div className="group-invite-actions">
                                <button
                                    type="button"
                                    className="group-invite-join"
                                    aria-label={`Join ${invite.name}`}
                                    disabled={busy}
                                    onClick={() => void answer(invite, 'join')}
                                >
                                    Join
                                </button>
                                <button
                                    type="button"
                                    className="group-invite-decline"
                                    aria-label={`Decline ${invite.name}`}
                                    disabled={busy}
                                    onClick={() => void answer(invite, 'decline')}
                                >
                                    Decline
                                </button>
                            </div>
                        </li>
                    ))}
                </ul>
            )}
            {notice && (
                <p className="group-invites-notice" role="status">
                    {notice}
                </p>
            )}
            {error && (
                <p className="group-invites-error" role="alert">
                    {error}
                </p>
            )}
        </section>
    );
};
