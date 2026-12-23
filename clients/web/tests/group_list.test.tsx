/** @vitest-environment jsdom */
//
// The list of groups this client holds, against a real (in-memory) store.

import '@testing-library/jest-dom';
import { describe, test, expect, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { IDBFactory } from 'fake-indexeddb';
import { GroupList } from '../src/GroupList';
import { MAX_GROUPS, addGroup, loadGroupIndex } from '../src/group_store';
import { StorageGate } from '../src/storage';

async function openGate(): Promise<StorageGate> {
    const gate = new StorageGate({ indexedDB: new IDBFactory(), keyBytes: new Uint8Array(32).fill(7) });
    await gate.open();
    return gate;
}

async function typeNameAndAdd(name: string) {
    fireEvent.change(screen.getByLabelText('Group name'), { target: { value: name } });
    fireEvent.click(screen.getByRole('button', { name: 'Add group' }));
}

describe('GroupList', () => {
    test('should_say_there_are_no_groups_when_none_are_stored', async () => {
        const gate = await openGate();

        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);

        expect(await screen.findByText('No groups yet. Name one to start.')).toBeInTheDocument();
    });

    test('should_list_the_stored_groups_by_name_in_order', async () => {
        const gate = await openGate();
        await addGroup(gate, 'Book club');
        await addGroup(gate, 'Family');

        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);

        await screen.findByRole('button', { name: 'Open group Family' });
        expect(screen.getAllByRole('listitem').map((item) => item.textContent)).toEqual(['Book club', 'Family']);
    });

    test('should_mark_only_the_open_group', async () => {
        const gate = await openGate();
        await addGroup(gate, 'Book club');
        await addGroup(gate, 'Family');

        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);

        expect(await screen.findByRole('button', { name: 'Open group Family' })).toHaveAttribute('aria-current', 'true');
        expect(screen.getByRole('button', { name: 'Open group Book club' })).not.toHaveAttribute('aria-current');
    });

    test('should_not_report_a_group_as_opened_when_only_listing', async () => {
        const gate = await openGate();
        await addGroup(gate, 'Book club');
        const onGroupOpened = vi.fn();

        render(<GroupList gate={gate} onGroupOpened={onGroupOpened} />);

        await screen.findByRole('button', { name: 'Open group Book club' });
        expect(onGroupOpened).not.toHaveBeenCalled();
    });

    test('should_not_report_the_open_group_when_it_is_chosen_again', async () => {
        const gate = await openGate();
        await addGroup(gate, 'Book club');
        const onGroupOpened = vi.fn();
        render(<GroupList gate={gate} onGroupOpened={onGroupOpened} />);

        fireEvent.click(await screen.findByRole('button', { name: 'Open group Book club' }));

        expect(onGroupOpened).not.toHaveBeenCalled();
    });

    test('should_store_and_report_a_group_that_is_opened', async () => {
        const gate = await openGate();
        const first = await addGroup(gate, 'Book club');
        await addGroup(gate, 'Family');
        const onGroupOpened = vi.fn();
        render(<GroupList gate={gate} onGroupOpened={onGroupOpened} />);

        fireEvent.click(await screen.findByRole('button', { name: 'Open group Book club' }));

        await waitFor(() => expect(onGroupOpened).toHaveBeenCalledWith(first.group.id));
        expect(onGroupOpened).toHaveBeenCalledTimes(1);
        expect((await loadGroupIndex(gate)).activeId).toBe(first.group.id);
    });

    test('should_store_a_new_group_and_open_it', async () => {
        const gate = await openGate();
        await addGroup(gate, 'Book club');
        const onGroupOpened = vi.fn();
        render(<GroupList gate={gate} onGroupOpened={onGroupOpened} />);
        await screen.findByRole('button', { name: 'Open group Book club' });

        await typeNameAndAdd('Family');

        expect(await screen.findByRole('button', { name: 'Open group Family' })).toHaveAttribute('aria-current', 'true');
        const stored = await loadGroupIndex(gate);
        expect(stored.groups.map((group) => group.name)).toEqual(['Book club', 'Family']);
        expect(onGroupOpened).toHaveBeenLastCalledWith(stored.activeId);
    });

    test('should_store_a_new_name_trimmed', async () => {
        const gate = await openGate();
        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);
        await screen.findByText('No groups yet. Name one to start.');

        await typeNameAndAdd('  Family  ');

        await screen.findByRole('button', { name: 'Open group Family' });
        expect((await loadGroupIndex(gate)).groups[0].name).toBe('Family');
    });

    test('should_clear_the_name_field_after_adding', async () => {
        const gate = await openGate();
        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);
        await screen.findByText('No groups yet. Name one to start.');

        await typeNameAndAdd('Family');

        await screen.findByRole('button', { name: 'Open group Family' });
        expect(screen.getByLabelText('Group name')).toHaveValue('');
    });

    test('should_refuse_an_empty_name_and_store_nothing', async () => {
        const gate = await openGate();
        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);
        await screen.findByText('No groups yet. Name one to start.');

        await typeNameAndAdd('   ');

        expect(await screen.findByRole('alert')).toHaveTextContent('Enter a name of 1 to 64 characters');
        expect((await loadGroupIndex(gate)).groups).toEqual([]);
    });

    test('should_refuse_a_name_with_an_invisible_character_and_store_nothing', async () => {
        const gate = await openGate();
        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);
        await screen.findByText('No groups yet. Name one to start.');

        await typeNameAndAdd(`Fam${String.fromCharCode(0x202e)}ily`);

        expect(await screen.findByRole('alert')).toHaveTextContent('without invisible characters');
        expect((await loadGroupIndex(gate)).groups).toEqual([]);
    });

    test('should_refuse_a_name_one_character_too_long', async () => {
        const gate = await openGate();
        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);
        await screen.findByText('No groups yet. Name one to start.');

        await typeNameAndAdd('a'.repeat(65));

        expect(await screen.findByRole('alert')).toBeInTheDocument();
        expect((await loadGroupIndex(gate)).groups).toEqual([]);
    });

    test('should_accept_a_name_of_the_maximum_length', async () => {
        const gate = await openGate();
        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);
        await screen.findByText('No groups yet. Name one to start.');

        await typeNameAndAdd('a'.repeat(64));

        await screen.findByRole('button', { name: `Open group ${'a'.repeat(64)}` });
        expect((await loadGroupIndex(gate)).groups).toHaveLength(1);
    });

    test('should_refuse_a_group_beyond_the_limit', async () => {
        const gate = await openGate();
        await gate.put('session', 'group-index', {
            version: 1,
            groups: Array.from({ length: MAX_GROUPS }, (_, i) => ({
                id: i.toString(16).padStart(32, '0'),
                name: `Group ${i}`,
                createdAt: 0,
            })),
            activeId: '0'.repeat(32),
        });
        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);
        await screen.findByRole('button', { name: 'Open group Group 0' });

        await typeNameAndAdd('One more');

        expect(await screen.findByRole('alert')).toHaveTextContent('You can hold at most 64 groups');
        expect((await loadGroupIndex(gate)).groups).toHaveLength(MAX_GROUPS);
    });

    test('should_read_the_store_again_when_the_refresh_token_changes', async () => {
        const gate = await openGate();
        const { rerender } = render(<GroupList gate={gate} onGroupOpened={vi.fn()} refreshToken={0} />);
        await screen.findByText('No groups yet. Name one to start.');
        await addGroup(gate, 'Added elsewhere');

        rerender(<GroupList gate={gate} onGroupOpened={vi.fn()} refreshToken={1} />);

        expect(await screen.findByRole('button', { name: 'Open group Added elsewhere' })).toBeInTheDocument();
    });

    test('should_say_so_when_the_store_cannot_be_read', async () => {
        const gate = { get: vi.fn().mockRejectedValue(new Error('closed')), put: vi.fn() } as unknown as StorageGate;

        render(<GroupList gate={gate} onGroupOpened={vi.fn()} />);

        expect(await screen.findByRole('alert')).toHaveTextContent('Your groups could not be read from this browser');
    });
});
