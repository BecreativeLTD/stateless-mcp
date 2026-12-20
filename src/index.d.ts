export type ToolResult = string | { text?: string; structured?: unknown; content?: Array<Record<string, unknown>> };
export interface ToolContext<A = AuthInfo | null> { request: Request; auth: A }
export interface Tool<A = any> {
  name: string;
  title?: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint?: boolean; [k: string]: unknown };
  run(args: Record<string, any>, ctx: ToolContext<A>): Promise<ToolResult> | ToolResult;
}
export interface ServerDefinition { name: string; title?: string; version: string; instructions?: string; tools: Tool[] }
export interface McpServer {
  handle(request: Request, options?: { auth?: unknown }): Promise<Response>;
  tools: Array<Omit<Tool, 'run'>>;
}
export function createServer(def: ServerDefinition): McpServer;
export function checkArgs(schema: Record<string, any>, args: unknown): string | null;
export function jsonResponse(body: unknown, status?: number, headers?: Record<string, string>): Response;
export const CORS: Record<string, string>;
export const PROTOCOL_VERSIONS: string[];

export interface AuthInfo { sub: string; scope: string; claims: Record<string, unknown>; expiresAt: number }
export interface AuthorizeRequest { clientId: string; clientName: string; redirectUri: string; state: string; codeChallenge: string; scope: string; resource: string }
export interface OAuthOptions {
  issuer: string;
  resource: string;
  secret: string;
  scopes?: string[];
  accessTtl?: number;
  refreshTtl?: number;
  codeTtl?: number;
  paths?: { authorize?: string; token?: string; register?: string };
  resourceName?: string;
  documentation?: string;
  useOnce?: (jti: string, exp: number) => Promise<boolean> | boolean;
}
export interface OAuth {
  authorizationServerMetadata(): Record<string, unknown>;
  protectedResourceMetadata(): Record<string, unknown>;
  wellKnown(request: Request): Response | null;
  register(request: Request): Promise<Response>;
  readAuthorize(requestOrUrl: Request | string): Promise<{ ok: true; request: AuthorizeRequest } | { ok: false; response: Response }>;
  approve(req: AuthorizeRequest, subject: string, claims?: Record<string, unknown>): Promise<string>;
  deny(req: AuthorizeRequest): string;
  token(request: Request): Promise<Response>;
  verify(request: Request): Promise<AuthInfo | null>;
  unauthorized(description?: string): Response;
  paths: { authorize: string; token: string; register: string };
}
export function createOAuth(options: OAuthOptions): OAuth;
export function safeRedirect(uri: string): boolean;
export function seal(secret: string, kind: string, payload: Record<string, unknown>): Promise<string>;
export function unseal<T = Record<string, any>>(secret: string, kind: string, token: string, now?: number): Promise<T | null>;
