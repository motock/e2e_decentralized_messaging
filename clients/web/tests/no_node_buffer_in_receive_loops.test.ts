import { readFileSync } from 'fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';

// The receive loops run in the browser, where Node's `Buffer` does not exist. These tests run
// in Node, where it does, so a `Buffer` call there passes every other test and then throws
// "Buffer is not defined" on the first real message. Pin the source instead.
function source(file: string): string {
    return readFileSync(path.resolve(__dirname, '..', 'src', file), 'utf8');
}

describe('receive loops do not use Node-only Buffer', () => {
    test('the direct receive loop does not call Buffer', () => {
        expect(source('Conversation.tsx')).not.toContain('Buffer.from(');
    });

    test('the group receive loop does not call Buffer', () => {
        expect(source('useGroupConversation.ts')).not.toContain('Buffer.from(');
    });
});
