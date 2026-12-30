import * as grpc from "@grpc/grpc-js";

export function createClient(ServiceClient: any, caCert: Buffer) {
  return new ServiceClient("users.internal:443", grpc.credentials.createSsl(caCert));
}

export function startServer(
  rootCert: Buffer,
  certChain: Buffer,
  privateKey: Buffer,
  verifyToken: (token: string) => boolean,
  callback: () => void,
) {
  const authInterceptor = (call: any) => {
    const token = call.metadata.get("authorization");
    return verifyToken(String(token));
  };
  const server = new grpc.Server({ interceptors: [authInterceptor] } as any);
  server.bindAsync(
    "0.0.0.0:443",
    grpc.ServerCredentials.createSsl(
      rootCert,
      [{ private_key: privateKey, cert_chain: certChain }],
      true,
    ),
    callback,
  );
  return server;
}
