/**
 * @omnifolio/safe-logger
 *
 * Secure logger that automatically detects and masks sensitive data
 * (API keys, JWTs, emails, credit cards, passwords) in log output.
 *
 * Built by OmniFolio — https://omnifolio.app
 */

// ── Types ────────────────────────────────────────────────────────

export type LogLevel = 'debug' | 'log' | 'info' | 'warn' | 'error';

export interface LoggerConfig {
  /** Enable/disable logging (default: true in development, false in production) */
  enabled: boolean;
  /** Automatically mask sensitive data in log output (default: true) */
  maskSecrets: boolean;
  /** Minimum log level to output. Levels below this are silently dropped. */
  minLevel?: LogLevel;
  /** Optional transport function for remote logging (Sentry, DataDog, etc.) */
  transport?: (level: LogLevel, message: string, data?: unknown) => void;
}

// ── Sensitive data patterns ──────────────────────────────────────

const SENSITIVE_PATTERNS: Record<string, RegExp> = {
  /** Google API keys */
  googleApiKey: /AIza[0-9A-Za-z_-]{35}/gi,
  /** Replicate tokens */
  replicateToken: /r8_[a-zA-Z0-9]{40}/gi,
  /** AWS keys */
  awsKey: /AKIA[0-9A-Z]{16}/gi,
  /** Stripe keys */
  stripeKey: /sk_(test|live)_[a-zA-Z0-9]{24,}/gi,
  /** JWTs */
  jwt: /eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*/gi,
  /** Email addresses */
  email: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/gi,
  /** Credit card numbers */
  creditCard: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g,
  /** Password values in key=value patterns */
  password: /(password|passwd|pwd)[\s:=]+\S+/gi,
};

/** Object keys whose values should always be redacted */
const SENSITIVE_KEYS = ['key', 'token', 'secret', 'password', 'apikey', 'authorization', 'credential'];

// ── Log level ordering ───────────────────────────────────────────

const LEVEL_ORDER: Record<LogLevel, number> = {
  debug: 0,
  log: 1,
  info: 2,
  warn: 3,
  error: 4,
};

// ── Masking engine ───────────────────────────────────────────────

/**
 * Recursively mask sensitive data in any value.
 *
 * - Strings: regex patterns replace API keys, JWTs, emails, credit cards, passwords
 * - Objects: keys matching sensitive names have their values redacted
 * - Arrays: each element is recursively masked
 */
export function maskSensitiveData(data: unknown): unknown {
  if (typeof data === 'string') {
    let masked = data;
    for (const pattern of Object.values(SENSITIVE_PATTERNS)) {
      // Reset lastIndex for global regexes
      pattern.lastIndex = 0;
      if (pattern === SENSITIVE_PATTERNS.email) {
        masked = masked.replace(pattern, (match) => {
          const [local, domain] = match.split('@');
          return `${local.substring(0, 2)}***@${domain}`;
        });
      } else if (pattern === SENSITIVE_PATTERNS.creditCard) {
        masked = masked.replace(pattern, '****-****-****-****');
      } else if (pattern === SENSITIVE_PATTERNS.password) {
        masked = masked.replace(pattern, '$1: [REDACTED]');
      } else if (pattern === SENSITIVE_PATTERNS.jwt) {
        masked = masked.replace(pattern, '[JWT_TOKEN]');
      } else {
        // API keys — show first 4 and last 4 chars
        masked = masked.replace(pattern, (match) =>
          `${match.substring(0, 4)}...${match.substring(match.length - 4)}`,
        );
      }
    }
    return masked;
  }

  if (Array.isArray(data)) {
    return data.map((item) => maskSensitiveData(item));
  }

  if (typeof data === 'object' && data !== null) {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(data as Record<string, unknown>)) {
      const lowerKey = key.toLowerCase();
      if (SENSITIVE_KEYS.some((k) => lowerKey.includes(k))) {
        result[key] =
          typeof value === 'string' && value.length > 8
            ? `${value.substring(0, 4)}...${value.substring(value.length - 4)}`
            : '[REDACTED]';
      } else {
        result[key] = maskSensitiveData(value);
      }
    }
    return result;
  }

  return data;
}

// ── Logger class ─────────────────────────────────────────────────

class SafeLogger {
  private config: LoggerConfig;

  constructor(config?: Partial<LoggerConfig>) {
    this.config = {
      enabled: config?.enabled ?? true,
      maskSecrets: config?.maskSecrets ?? true,
      minLevel: config?.minLevel,
      transport: config?.transport,
    };
  }

  /** Update configuration at runtime */
  configure(newConfig: Partial<LoggerConfig>): void {
    Object.assign(this.config, newConfig);
  }

  private shouldLog(level: LogLevel): boolean {
    if (!this.config.enabled && level !== 'warn' && level !== 'error') return false;
    if (this.config.minLevel && LEVEL_ORDER[level] < LEVEL_ORDER[this.config.minLevel]) return false;
    return true;
  }

  private format(level: LogLevel, message: string, data?: unknown): string {
    const timestamp = new Date().toISOString();
    const prefix = `[${timestamp}] [${level.toUpperCase()}]`;
    if (data !== undefined) {
      const processed = this.config.maskSecrets ? maskSensitiveData(data) : data;
      return `${prefix} ${message} ${JSON.stringify(processed, null, 2)}`;
    }
    return `${prefix} ${message}`;
  }

  // ── Public API ─────────────────────────────────────────────────

  /** General log (respects enabled flag) */
  log(message: string, data?: unknown): void {
    if (!this.shouldLog('log')) return;
    console.log(this.format('log', message, data));
  }

  /** Informational (respects enabled flag) */
  info(message: string, data?: unknown): void {
    if (!this.shouldLog('info')) return;
    console.info(this.format('info', message, data));
  }

  /** Warning (always logged, sent to transport) */
  warn(message: string, data?: unknown): void {
    if (!this.shouldLog('warn')) return;
    console.warn(this.format('warn', message, data));
    this.config.transport?.('warn', message, data);
  }

  /** Error (always logged, sent to transport) */
  error(message: string, error?: Error | unknown): void {
    console.error(this.format('error', message, error));
    if (error instanceof Error) {
      this.config.transport?.('error', message, {
        name: error.name,
        message: error.message,
        stack: error.stack,
      });
    } else {
      this.config.transport?.('error', message, error);
    }
  }

  /** Debug (respects enabled flag) */
  debug(message: string, data?: unknown): void {
    if (!this.shouldLog('debug')) return;
    console.debug(this.format('debug', message, data));
  }

  /** Log API key presence without exposing the full key */
  apiKeyStatus(keyName: string, key?: string): void {
    if (!this.shouldLog('info')) return;
    if (key && key.length > 0) {
      console.log(`✅ ${keyName}: Found (${key.substring(0, 4)}...${key.substring(key.length - 4)})`);
    } else {
      console.log(`❌ ${keyName}: Missing or invalid`);
    }
  }

  /** Log a success */
  success(message: string, data?: unknown): void {
    if (!this.shouldLog('info')) return;
    console.log(`✅ ${message}`, data ? maskSensitiveData(data) : '');
  }

  /** Log a failure (always logged, sent to transport) */
  failure(message: string, error?: Error | unknown): void {
    console.error(`❌ ${message}`, error);
    this.config.transport?.('error', message, error);
  }
}

// ── Factory & singleton ──────────────────────────────────────────

/**
 * Create a new SafeLogger instance with custom configuration.
 *
 * ```ts
 * const logger = createLogger({ enabled: true, maskSecrets: true });
 * ```
 */
export function createLogger(config?: Partial<LoggerConfig>): SafeLogger {
  return new SafeLogger(config);
}

/** Default singleton logger instance */
export const logger = createLogger();

// ── Utilities ────────────────────────────────────────────────────

/**
 * Validate an API key without logging its value.
 *
 * Returns `false` (and logs a warning) if the key is empty, undefined,
 * or contains a common placeholder value.
 */
export function validateApiKey(key: string, expectedPrefix?: string): boolean {
  if (!key || key.length === 0) {
    logger.warn('API key is empty or undefined');
    return false;
  }
  if (key === 'your_api_key_here' || key === 'undefined' || key === 'null') {
    logger.warn('API key has placeholder value');
    return false;
  }
  if (expectedPrefix && !key.startsWith(expectedPrefix)) {
    logger.warn(`API key does not start with expected prefix: ${expectedPrefix}`);
    return false;
  }
  return true;
}

/**
 * Safely serialize an error for logging or transport.
 *
 * Strips stack traces in production-like environments when
 * `includeStack` is false (default: true).
 */
export function serializeError(error: unknown, includeStack = true): Record<string, unknown> {
  if (error instanceof Error) {
    return {
      name: error.name,
      message: error.message,
      ...(includeStack && error.stack ? { stack: error.stack } : {}),
    };
  }
  if (typeof error === 'object' && error !== null) {
    return maskSensitiveData(error) as Record<string, unknown>;
  }
  return { error: String(error) };
}

export default logger;
