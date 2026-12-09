import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseUri } from '../dist/helper/index.mjs';

test('parseUri parses public at:// URIs', () => {
	const parsed = parseUri('at://did:plc:abc123/app.bsky.feed.post/3kxyz');
	assert.equal(parsed?.repo, 'did:plc:abc123');
	assert.equal(parsed?.collection, 'app.bsky.feed.post');
	assert.equal(parsed?.rkey, '3kxyz');
	assert.equal(parseUri('at://did:plc:abc123')?.collection, undefined);
});

test('parseUri returns undefined for space and invalid URIs', () => {
	assert.equal(parseUri('at:space/did:plc:abc123/app.example.space/self'), undefined);
	assert.equal(parseUri('https://example.com'), undefined);
	assert.equal(parseUri('not a uri'), undefined);
});
