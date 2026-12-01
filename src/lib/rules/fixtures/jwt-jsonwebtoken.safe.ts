declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
  });
}

export function signShortLivedAccessToken(userId: string) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET!, {
    algorithm: "HS256",
    expiresIn: "15m",
  });
}

export function signWithExplicitExpClaim(userId: string) {
  return jwt.sign(
    { sub: userId, exp: Math.floor(Date.now() / 1000) + 900 },
    process.env.JWT_SECRET!,
    { algorithm: "HS256" },
  );
}
