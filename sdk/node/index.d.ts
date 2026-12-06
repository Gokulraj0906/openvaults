export interface ClientOptions {
  address?: string;
  token?: string;
  caCert?: string;
  clientCert?: string;
  clientKey?: string;
  insecureSkipVerify?: boolean;
  timeoutMs?: number;
  retries?: number;
  cacheTtlMs?: number;
  staleIfErrorMs?: number;
}

export interface AuthInfo {
  client_token: string;
  accessor: string;
  policies: string[];
  renewable: boolean;
  ttl: number;
  expires_at: string | null;
  display_name: string;
  meta?: Record<string, string>;
}

export declare class OpenVaultError extends Error {
  status: number;
  errors: string[];
  requestId?: string;
  readonly notFound: boolean;
  readonly permissionDenied: boolean;
  readonly sealed: boolean;
}

type Bytes = string | Buffer | Uint8Array;

export declare class Client {
  constructor(opts?: ClientOptions);
  static fromEnv(extra?: ClientOptions): Client;
  address: string;
  token: string;
  request<T = any>(method: string, path: string, body?: unknown): Promise<T>;

  sealStatus(): Promise<{ initialized: boolean; sealed: boolean; threshold: number; shares: number; progress: number; version: string }>;
  init(shares?: number, threshold?: number): Promise<{ keys_base64: string[]; root_token: string }>;
  unseal(share: string): Promise<{ sealed: boolean; progress: number; threshold: number }>;
  seal(): Promise<null>;

  approleLogin(roleId: string, secretId: string): Promise<AuthInfo>;
  lookupSelf(): Promise<Omit<AuthInfo, "client_token">>;
  renewSelf(increment?: string): Promise<Omit<AuthInfo, "client_token">>;
  createToken(opts?: { policies?: string[]; ttl?: string; num_uses?: number; display_name?: string; renewable?: boolean }): Promise<AuthInfo>;
  revokeSelf(): Promise<null>;

  kvGet<T = Record<string, any>>(path: string, version?: number): Promise<T>;
  kvPut(path: string, data: Record<string, any>, cas?: number): Promise<number>;
  kvPatch(path: string, data: Record<string, any>): Promise<number>;
  kvDelete(path: string): Promise<null>;
  kvList(prefix?: string): Promise<string[]>;
  kvMetadata(path: string): Promise<any>;

  createKey(name: string, type?: "aes256-gcm" | "ed25519" | "ecdsa-p256" | "ml-dsa-65" | "hybrid-ed25519-ml-dsa-65"): Promise<any>;
  encrypt(key: string, plaintext: Bytes, context?: Bytes): Promise<string>;
  decrypt(key: string, ciphertext: string, context?: Bytes): Promise<Buffer>;
  rewrap(key: string, ciphertext: string, context?: Bytes): Promise<string>;
  dataKey(key: string, bits?: 128 | 256 | 512): Promise<{ plaintext: Buffer; ciphertext: string }>;
  sign(key: string, data: Bytes): Promise<string>;
  verify(key: string, data: Bytes, signature: string): Promise<boolean>;
  hmac(key: string, data: Bytes): Promise<string>;
}
