import { describe, expect, it } from 'vitest';
import { InMemoryTenantStore, itemPath } from '../src/store/firestore.js';
import { makeItem } from './helpers.js';

describe('tenant-scoped store', () => {
  it('item paths are always scoped under the tenant', () => {
    expect(itemPath('tenant-1', 'mail', 'm1')).toBe('tenants/tenant-1/feeds/mail/items/m1');
  });

  it('a cross-tenant read returns nothing', async () => {
    const store = new InMemoryTenantStore();
    await store.putItem('tenant-1', makeItem('mail', { id: 'secret' }));
    expect(await store.getItem('tenant-2', 'mail', 'secret')).toBeUndefined();
    expect(await store.listByAccount('tenant-2', 'sub-123')).toEqual([]);
  });

  it('listByAccount returns only the requested account within the tenant', async () => {
    const store = new InMemoryTenantStore();
    await store.putItem('tenant-1', makeItem('mail', { id: 'a', accountId: 'sub-1' }));
    await store.putItem('tenant-1', makeItem('mail', { id: 'b', accountId: 'sub-2' }));
    await store.putItem('tenant-1', makeItem('tasks', { id: 'c', accountId: 'sub-1' }));
    const all = await store.listByAccount('tenant-1', 'sub-1');
    expect(all.map((i) => i.id).sort()).toEqual(['a', 'c']);
    const mailOnly = await store.listByAccount('tenant-1', 'sub-1', 'mail');
    expect(mailOnly.map((i) => i.id)).toEqual(['a']);
  });

  it('purgeAccount deletes everything for one account and nothing for others', async () => {
    const store = new InMemoryTenantStore();
    await store.putItem('tenant-1', makeItem('mail', { id: 'a', accountId: 'sub-1' }));
    await store.putItem('tenant-1', makeItem('notes', { id: 'b', accountId: 'sub-1' }));
    await store.putItem('tenant-1', makeItem('mail', { id: 'c', accountId: 'sub-2' }));
    const purged = await store.purgeAccount('tenant-1', 'sub-1');
    expect(purged).toBe(2);
    expect(await store.listByAccount('tenant-1', 'sub-1')).toEqual([]);
    expect((await store.listByAccount('tenant-1', 'sub-2')).map((i) => i.id)).toEqual(['c']);
  });
});
