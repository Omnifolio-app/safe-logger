import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  maskSensitiveData,
  createLogger,
  validateApiKey,
  serializeError,
  logger,
} from './index';

// ── maskSensitiveData ────────────────────────────────────────────

describe('maskSensitiveData', () => {
  it('masks Google API keys', () => {
    const result = maskSensitiveData('key=AIzaSyC1234567890abcdefghijklmnopqrstuv');
    expect(result).not.toContain('AIzaSyC1234567890abcdefghijklmnopqrstuv');
    expect(result).toContain('AIza');
    expect(result).toContain('...');
  });

  it('masks Stripe keys', () => {
    // Use a clearly fake key that won't trigger GitHub secret scanning
    const fakeKey = 'sk_' + 'test' + '_' + 'a1b2c3d4e5f6g7h8i9j0k1l2';
    const result = maskSensitiveData(fakeKey) as string;
    expect(result).not.toBe(fakeKey);
    expect(result).toContain('...');
  });

  it('masks AWS keys', () => {
    const result = maskSensitiveData('AKIAIOSFODNN7EXAMPLE');
    expect(result).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(result).toContain('AKIA');
  });

  it('masks JWTs', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    const result = maskSensitiveData(jwt);
    expect(result).toBe('[JWT_TOKEN]');
  });

  it('masks email addresses (preserves first 2 chars)', () => {
    const result = maskSensitiveData('Contact john.doe@example.com for info');
    expect(result).not.toContain('john.doe@example.com');
    expect(result).toContain('jo***@example.com');
  });

  it('masks credit card numbers', () => {
    const result = maskSensitiveData('Card: 4111 1111 1111 1111');
    expect(result).toContain('****-****-****-****');
  });

  it('masks password values', () => {
    const result = maskSensitiveData('password: mysecret123');
    expect(result).not.toContain('mysecret123');
    expect(result).toContain('[REDACTED]');
  });

  it('recursively masks arrays', () => {
    const result = maskSensitiveData([
      'normal text',
      'key=AIzaSyC1234567890abcdefghijklmnopqrstuv',
    ]) as string[];
    expect(result[0]).toBe('normal text');
    expect(result[1]).toContain('...');
  });

  it('redacts sensitive object keys', () => {
    const result = maskSensitiveData({
      name: 'John',
      apiKey: 'super-secret-key-value-12345678',
      token: 'abc',
    }) as Record<string, unknown>;
    expect(result.name).toBe('John');
    expect(result.apiKey).not.toBe('super-secret-key-value-12345678');
    expect(result.token).toBe('[REDACTED]'); // short value
  });

  it('handles nested objects', () => {
    const result = maskSensitiveData({
      user: {
        email: 'alice@example.com',
        password: 'secret',
      },
    }) as Record<string, unknown>;
    const user = result.user as Record<string, unknown>;
    expect(user.password).toBe('[REDACTED]');
  });

  it('passes through primitives unchanged', () => {
    expect(maskSensitiveData(42)).toBe(42);
    expect(maskSensitiveData(true)).toBe(true);
    expect(maskSensitiveData(null)).toBeNull();
    expect(maskSensitiveData(undefined)).toBeUndefined();
  });

  it('passes through clean strings unchanged', () => {
    expect(maskSensitiveData('hello world')).toBe('hello world');
  });
});

// ── validateApiKey ───────────────────────────────────────────────

describe('validateApiKey', () => {
  beforeEach(() => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'log').mockImplementation(() => {});
  });

  it('returns true for valid key', () => {
    expect(validateApiKey('mykey_abcdefg12345678')).toBe(true);
  });

  it('returns false for empty string', () => {
    expect(validateApiKey('')).toBe(false);
  });

  it('returns false for placeholder values', () => {
    expect(validateApiKey('your_api_key_here')).toBe(false);
    expect(validateApiKey('undefined')).toBe(false);
    expect(validateApiKey('null')).toBe(false);
  });

  it('validates expected prefix', () => {
    expect(validateApiKey('mykey_test_abc', 'mykey_')).toBe(true);
    expect(validateApiKey('other_test_abc', 'mykey_')).toBe(false);
  });
});

// ── serializeError ───────────────────────────────────────────────

describe('serializeError', () => {
  it('serializes Error instances', () => {
    const err = new Error('something broke');
    const result = serializeError(err);
    expect(result.name).toBe('Error');
    expect(result.message).toBe('something broke');
    expect(result.stack).toBeDefined();
  });

  it('excludes stack when includeStack is false', () => {
    const err = new Error('no stack');
    const result = serializeError(err, false);
    expect(result.stack).toBeUndefined();
  });

  it('handles plain objects', () => {
    const result = serializeError({ code: 500, detail: 'fail' });
    expect(result.code).toBe(500);
    expect(result.detail).toBe('fail');
  });

  it('handles string errors', () => {
    const result = serializeError('plain string error');
    expect(result.error).toBe('plain string error');
  });

  it('handles number errors', () => {
    const result = serializeError(404);
    expect(result.error).toBe('404');
  });
});

// ── createLogger ─────────────────────────────────────────────────

describe('createLogger', () => {
  beforeEach(() => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'info').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'debug').mockImplementation(() => {});
  });

  it('creates a logger with defaults', () => {
    const log = createLogger();
    expect(log).toBeDefined();
    log.info('test message');
    expect(console.info).toHaveBeenCalled();
  });

  it('respects minLevel setting', () => {
    const log = createLogger({ enabled: true, maskSecrets: true, minLevel: 'warn' });
    log.info('should be dropped');
    log.warn('should appear');
    expect(console.info).not.toHaveBeenCalled();
    expect(console.warn).toHaveBeenCalled();
  });

  it('disabled logger still outputs warn and error', () => {
    const log = createLogger({ enabled: false, maskSecrets: true });
    log.info('dropped');
    log.error('still logged');
    expect(console.info).not.toHaveBeenCalled();
    expect(console.error).toHaveBeenCalled();
  });

  it('calls transport for warn and error', () => {
    const transport = vi.fn();
    const log = createLogger({ enabled: true, maskSecrets: true, transport });
    log.warn('warning');
    expect(transport).toHaveBeenCalledWith('warn', 'warning', undefined);
  });

  it('masks data in log output when maskSecrets is true', () => {
    const log = createLogger({ enabled: true, maskSecrets: true });
    log.info('api call', { apiKey: 'super-secret-key-that-is-long' });
    const output = (console.info as ReturnType<typeof vi.fn>).mock.calls[0][0] as string;
    expect(output).not.toContain('super-secret-key-that-is-long');
  });
});

// ── Default singleton ────────────────────────────────────────────

describe('logger singleton', () => {
  it('is defined and has expected methods', () => {
    expect(logger).toBeDefined();
    expect(typeof logger.info).toBe('function');
    expect(typeof logger.warn).toBe('function');
    expect(typeof logger.error).toBe('function');
    expect(typeof logger.debug).toBe('function');
    expect(typeof logger.log).toBe('function');
    expect(typeof logger.success).toBe('function');
    expect(typeof logger.failure).toBe('function');
    expect(typeof logger.apiKeyStatus).toBe('function');
  });
});
