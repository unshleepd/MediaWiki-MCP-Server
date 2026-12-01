import type { CallToolResult } from '@modelcontextprotocol/server';
import type { Tool } from '../runtime/tool.ts';
import type { ToolContext } from '../runtime/context.ts';
import { usesOAuthSignIn } from '../runtime/authShape.ts';
import { getRuntimeToken } from '../runtime/requestContext.ts';
import { verifyWriteGrants } from '../auth/writeGrants.ts';

export const verifyOAuthWriteGrants: Tool<Record<string, never>> = {
	name: 'verify-oauth-write-grants',
	offeredWhen: (c) => c.transport === 'stdio',
	description:
		'Checks the configured required write grants against the current stdio OAuth token and its client. Returns verified and required_grants without token values. Sign-in or refresh can occur. This is a point-in-time check, not a guarantee of later writes; each protected write checks its own token again. For stored token metadata, use oauth-status.',
	inputSchema: {},
	annotations: {
		title: 'Verify OAuth write grants',
		readOnlyHint: true,
		destructiveHint: false,
		idempotentHint: true,
		openWorldHint: true,
	},
	failureVerb: 'verify OAuth write grants',

	async handle(_args, ctx: ToolContext): Promise<CallToolResult> {
		const { key, config } = ctx.wiki;
		const required = config.oauth2RequiredWriteGrants;
		if (
			ctx.auth.transport !== 'stdio' ||
			ctx.auth.stdioSignIn === null ||
			!usesOAuthSignIn(config) ||
			required === undefined ||
			config.readOnly === true
		) {
			return ctx.format.permissionDenied(
				'Write-grant verification requires a writable wiki with stdio OAuth sign-in and configured required grants.',
			);
		}
		const token = getRuntimeToken(key);
		if (token === undefined) {
			return ctx.format.error('authentication', 'OAuth login required.');
		}
		try {
			await verifyWriteGrants(config.server, config.scriptpath, token, required);
		} catch {
			return ctx.format.permissionDenied('OAuth write grants could not be verified.');
		}
		return ctx.format.ok({ verified: true, required_grants: required });
	},
};
