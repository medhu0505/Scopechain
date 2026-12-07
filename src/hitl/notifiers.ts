/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import net from 'node:net';
import type { ApprovalRecord, HitlConfig, HitlNotifier } from '../types.js';

/**
 * Default HITL notifier: writes a structured approval prompt to `stderr` so
 * MCP `stdio` JSON-RPC framing on `stdout` is never corrupted.
 */
export class TerminalHitlNotifier implements HitlNotifier {
  public readonly name = 'terminal';
  private readonly writeFn: (text: string) => void;

  constructor(writeFn?: (text: string) => void) {
    this.writeFn = writeFn ?? ((text) => process.stderr.write(text));
  }

  public async notify(
    record: ApprovalRecord,
    brokerBaseUrl: string,
  ): Promise<void> {
    let prettyArgs = record.canonical_payload;
    try {
      const parsed = JSON.parse(record.canonical_payload) as {
        arguments?: unknown;
      };
      prettyArgs = JSON.stringify(parsed.arguments ?? parsed, null, 2);
    } catch {
      // Fall back to canonical JSON string
    }

    const expiresIso = new Date(record.expires_at).toISOString();
    const banner = [
      '',
      '========================================================================',
      `[scopechain HITL] Approval required for tool "${record.tool_name}"`,
      `  Approval ID  : ${record.approval_id}`,
      `  Matched Rule : ${record.matched_rule}`,
      `  Reason       : ${record.reason}`,
      `  Payload Hash : ${record.payload_hash}`,
      `  Traceparent  : ${record.traceparent}`,
      `  Expires UTC  : ${expiresIso}`,
      '  Arguments    :',
      ...prettyArgs.split('\n').map((line) => `    ${line}`),
      '',
      `  Approve CLI  : scopechain approve ${record.approval_id}`,
      `  Deny CLI     : scopechain deny ${record.approval_id}`,
      `  HTTP API     : POST ${brokerBaseUrl}/approvals/${record.approval_id}/decision`,
      '========================================================================',
      '',
    ].join('\n');

    this.writeFn(banner);
  }
}

function validateSlackWebhookUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error('Slack webhook URL must use https://');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    net.isIP(host) !== 0
  ) {
    throw new Error('Slack webhook URL must not target localhost or raw IP addresses');
  }
  return parsed;
}

/**
 * Optional Slack Incoming Webhook notifier sending tool name, arguments,
 * exact SHA-256 `payload_hash`, and CLI decision commands.
 */
export class SlackHitlNotifier implements HitlNotifier {
  public readonly name = 'slack';
  private readonly webhookUrl: URL;
  private readonly fetchImpl: typeof fetch;

  constructor(webhookUrl: string, fetchImpl: typeof fetch = fetch) {
    this.webhookUrl = validateSlackWebhookUrl(webhookUrl);
    this.fetchImpl = fetchImpl;
  }

  public async notify(
    record: ApprovalRecord,
    brokerBaseUrl: string,
  ): Promise<void> {
    let prettyArgs = record.canonical_payload;
    try {
      const parsed = JSON.parse(record.canonical_payload) as {
        arguments?: unknown;
      };
      prettyArgs = JSON.stringify(parsed.arguments ?? parsed, null, 2);
    } catch {
      // Keep canonical string
    }

    const body = {
      text: `[scopechain HITL] Approval required for tool \`${record.tool_name}\` (${record.approval_id})`,
      blocks: [
        {
          type: 'header',
          text: {
            type: 'plain_text',
            text: `scopechain HITL Approval Required: ${record.tool_name}`,
          },
        },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*Approval ID:*\n\`${record.approval_id}\`` },
            { type: 'mrkdwn', text: `*Matched Rule:*\n\`${record.matched_rule}\`` },
            { type: 'mrkdwn', text: `*Expires:*\n${new Date(record.expires_at).toISOString()}` },
            { type: 'mrkdwn', text: `*Traceparent:*\n\`${record.traceparent}\`` },
          ],
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*Payload Hash (SHA-256 RFC 8785 JCS):*\n\`${record.payload_hash}\`\n*Arguments:*\n\`\`\`${prettyArgs}\`\`\``,
          },
        },
        {
          type: 'context',
          elements: [
            {
              type: 'mrkdwn',
              text: `Approve: \`scopechain approve ${record.approval_id}\` | Deny: \`scopechain deny ${record.approval_id}\` | Endpoint: \`${brokerBaseUrl}/approvals/${record.approval_id}/decision\``,
            },
          ],
        },
      ],
    };

    const response = await this.fetchImpl(this.webhookUrl.toString(), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      throw new Error(`Slack webhook notification failed with HTTP ${response.status}`);
    }
  }
}

/**
 * Builds the configured list of HITL notifiers from `policy.yaml`.
 */
export function createHitlNotifiers(config: HitlConfig): HitlNotifier[] {
  const notifiers: HitlNotifier[] = [];

  if (config.notifiers.terminal.enabled) {
    notifiers.push(new TerminalHitlNotifier());
  }

  if (config.notifiers.slack.enabled) {
    const envUrl = process.env[config.notifiers.slack.webhook_url_env];
    const resolvedUrl = envUrl?.trim() || config.notifiers.slack.webhook_url?.trim();
    if (resolvedUrl) {
      notifiers.push(new SlackHitlNotifier(resolvedUrl));
    }
  }

  return notifiers;
}
