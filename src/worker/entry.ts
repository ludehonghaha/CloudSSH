import type { Env } from '../types';
import { handleMcpGateway } from './mcp-gateway';
import { authenticateMcpRequest, handleMcpOAuthRoute } from './mcp-oauth';
import rdpEntry from './rdp-entry';

export {
  MCPExecutionDO,
  MobileAuthDO,
  RdpAuthorityDO,
  SSHSessionDO,
  SSHShareDO,
  UserDBDO,
} from './rdp-entry';

type BaseWorker = {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> | Response;
};

/** Wrap a base Worker entry with Fork OAuth 2.1 discovery and dual MCP dispatch. */
export function wrapForkEntry(baseWorker: BaseWorker): {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response>;
} {
  return {
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
      const oauthResponse = await handleMcpOAuthRoute(request, env);
      if (oauthResponse) return oauthResponse;

      const url = new URL(request.url);
      if (url.pathname === '/mcp') {
        const authHeader = request.headers.get('Authorization');
        if (authHeader) {
          const forkAuth = await authenticateMcpRequest(request, env);
          if (forkAuth) {
            return handleMcpGateway(request, env);
          }
          // 非 Fork OAuth/OPS Token：若部署了原生 MCPExecutionDO，回退给上游原生 MCP Server 处理
          if (env.MCP_EXECUTION) {
            return baseWorker.fetch(request, env, ctx);
          }
          return handleMcpGateway(request, env);
        }

        // 未带 Authorization 头时，若已配置 Fork Ops/OAuth，优先返回 OAuth 2.1 Bearer Challenge
        if (env.OPS_API_TOKEN?.trim() && env.OPS_GITHUB_ID?.trim()) {
          return handleMcpGateway(request, env);
        }
        return baseWorker.fetch(request, env, ctx);
      }

      return baseWorker.fetch(request, env, ctx);
    },
  };
}

export default wrapForkEntry(rdpEntry);
