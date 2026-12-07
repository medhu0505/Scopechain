/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export { validateStreamableHttpHeaders } from './headers.js';
export {
  StreamableHttpMcpProxy,
  type StreamableHttpMcpProxyOptions,
} from './http-proxy.js';
export {
  PolicyInterceptor,
  SCOPECHAIN_APPROVAL_HEADER,
  SCOPECHAIN_APPROVAL_META_KEY,
  SCOPECHAIN_APPROVAL_PENDING_CODE,
  SCOPECHAIN_POLICY_DENIED_CODE,
  type InterceptToolCallInput,
  type InterceptToolCallResult,
  type PolicyInterceptorDeps,
} from './interceptor.js';
export {
  StdioMcpProxy,
  type StdioMcpProxyOptions,
} from './stdio-proxy.js';
