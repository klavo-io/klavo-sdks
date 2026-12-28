/**
 * RFC 8628 Device Authorization CLI login helper honoring slow_down.
 */

import { pollDeviceToken, startDeviceAuthorization } from "@klavo-io/js";

export async function runDeviceLogin(options: {
  issuer: string;
  clientId: string;
  scope?: string;
  resource?: string;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
  onPrompt?: (msg: string) => void;
}): Promise<Record<string, unknown>> {
  const auth = await startDeviceAuthorization({
    issuer: options.issuer,
    clientId: options.clientId,
    scope: options.scope,
    resource: options.resource,
    fetchImpl: options.fetchImpl,
  });

  const promptFn = options.onPrompt ?? ((msg: string) => console.log(msg));
  promptFn(
    `Open ${auth.verification_uri} and enter code: ${auth.user_code}` +
      (auth.verification_uri_complete ? `\nDirect URL: ${auth.verification_uri_complete}` : "")
  );

  return pollDeviceToken({
    issuer: options.issuer,
    clientId: options.clientId,
    deviceCode: auth.device_code,
    intervalSeconds: auth.interval,
    expiresInSeconds: auth.expires_in,
    fetchImpl: options.fetchImpl,
    sleepImpl: options.sleepImpl,
  });
}
