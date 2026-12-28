declare module "expo-crypto" {
  export const CryptoDigestAlgorithm: {
    readonly SHA256: string;
  };
  export const CryptoEncoding: {
    readonly BASE64: string;
    readonly HEX: string;
  };
  export function getRandomBytes(byteCount: number): Uint8Array;
  export function getRandomBytesAsync(byteCount: number): Promise<Uint8Array>;
  export function digestStringAsync(
    algorithm: string,
    data: string,
    options?: { encoding?: string }
  ): Promise<string>;
}
