declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function decodeWithoutVerify(token: string) {
  return jwt.decode(token);
}

export function verifyIgnoringExpiration(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
    ignoreExpiration: true,
  });
}

export function verifyAllowingNoneAlg(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256", "none"],
  });
}

export function signWithLiteralSecret(userId: string) {
  return jwt.sign({ sub: userId }, "hardcoded-jwt-secret", {
    algorithm: "HS256",
    expiresIn: "15m",
  });
}

export function signWithExcessiveExpiry(userId: string) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET!, {
    algorithm: "HS256",
    expiresIn: "30d",
  });
}

export function signWithoutExpiry(userId: string) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET!);
}
