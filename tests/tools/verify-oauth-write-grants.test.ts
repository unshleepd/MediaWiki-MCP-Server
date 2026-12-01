import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Tool } from '../../src/runtime/tool.ts';
import { dispatch } from '../../src/runtime/dispatcher.ts';
import { getRuntimeToken } from '../../src/runtime/requestContext.ts';
import { verifyOAuthWriteGrants } from '../../src/tools/verify-oauth-write-grants.ts';
import { ctxForWiki } from '../helpers/fakeContext.ts';

const grant = 'createeditmovepage';
const config = {
	sitename: 'Test',
	server: 'https://wiki.example',
	articlepath: '/wiki',
	scriptpath: '/w',
	oauth2ClientId: 'client',
	oauth2RequiredWriteGrants: [grant],
};

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

describe('verify-oauth-write-grants', () => {
	it('checks both resources with the acquired token and reports only the policy', async () => {
		const ctx = ctxForWiki(config, 'stdio');
		vi.spyOn(ctx.auth.stdioSignIn!, 'acquire').mockResolvedValue('secret-token');
		const fetchMock = vi.fn(async (url: URL, init: RequestInit) => {
			expect(new Headers(init.headers).get('Authorization')).toBe('Bearer secret-token');
			return Response.json(
				url.pathname.endsWith('/scopes') ? { scopes: [grant, 'extra'] } : { grants: [grant] },
			);
		});
		vi.stubGlobal('fetch', fetchMock);
		const result = await dispatch(verifyOAuthWriteGrants, ctx)({});
		expect(result.structuredContent).toEqual({
			verified: true,
			required_grants: [grant],
			wiki: 'wiki-key',
		});
		expect(JSON.stringify(result)).not.toContain('secret-token');
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('does not authorize a later write after the token changes', async () => {
		const ctx = ctxForWiki(config, 'stdio');
		vi.spyOn(ctx.auth.stdioSignIn!, 'acquire')
			.mockResolvedValueOnce('first-token')
			.mockResolvedValueOnce('second-token');
		vi.stubGlobal(
			'fetch',
			vi.fn(async (url: URL, init: RequestInit) => {
				const token = new Headers(init.headers).get('Authorization');
				return Response.json(
					url.pathname.endsWith('/scopes')
						? { scopes: [grant] }
						: { grants: token === 'Bearer first-token' ? [grant] : [] },
				);
			}),
		);
		const write = vi.fn(async () => ({ content: [{ type: 'text' as const, text: 'written' }] }));
		const tool: Tool<Record<string, never>> = {
			name: 'test-write',
			description: 'Test write',
			inputSchema: {},
			annotations: { readOnlyHint: false },
			handle: write,
		};
		expect((await dispatch(verifyOAuthWriteGrants, ctx)({})).isError).toBeUndefined();
		expect((await dispatch(tool, ctx)({})).isError).toBe(true);
		expect(write).not.toHaveBeenCalled();
		expect(getRuntimeToken('wiki-key')).toBeUndefined();
	});

	it.each([
		[[], [grant]],
		[[grant], []],
		[[grant], { unexpected: grant }],
	])('fails closed for missing or malformed grants', async (scopes, grants) => {
		const ctx = ctxForWiki(config, 'stdio');
		vi.spyOn(ctx.auth.stdioSignIn!, 'acquire').mockResolvedValue('secret-token');
		vi.stubGlobal(
			'fetch',
			vi.fn(async (url: URL) =>
				Response.json(url.pathname.endsWith('/scopes') ? { scopes } : { grants }),
			),
		);
		const result = await dispatch(verifyOAuthWriteGrants, ctx)({});
		expect(result.isError).toBe(true);
		expect(JSON.stringify(result)).not.toContain('secret-token');
	});

	it('fails closed on resource errors without disclosing token values', async () => {
		const ctx = ctxForWiki(config, 'stdio');
		vi.spyOn(ctx.auth.stdioSignIn!, 'acquire').mockResolvedValue('secret-token');
		vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('secret-token')));
		const result = await dispatch(verifyOAuthWriteGrants, ctx)({});
		expect(result.isError).toBe(true);
		expect(JSON.stringify(result)).not.toContain('secret-token');
	});

	it.each([
		[{ ...config, oauth2RequiredWriteGrants: undefined }, 'stdio'],
		[{ ...config, oauth2ClientId: undefined }, 'stdio'],
		[{ ...config, readOnly: true }, 'stdio'],
		[config, 'http'],
	] as const)('rejects unsupported configurations', async (wiki, transport) => {
		const ctx = ctxForWiki(wiki, transport);
		if (ctx.auth.stdioSignIn !== null) {
			vi.spyOn(ctx.auth.stdioSignIn, 'acquire').mockResolvedValue('secret-token');
		}
		const result = await dispatch(verifyOAuthWriteGrants, ctx)({});
		expect(result.isError).toBe(true);
		expect(result.structuredContent).toBeUndefined();
	});
});
