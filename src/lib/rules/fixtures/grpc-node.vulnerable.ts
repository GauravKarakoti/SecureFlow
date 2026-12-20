import * as grpc from "@grpc/grpc-js";

export function createClient(ServiceClient: any) {
  return new ServiceClient("users.internal:50051", grpc.credentials.createInsecure());
}

export function startServer(callback: () => void) {
  const server = new grpc.Server();
  server.bindAsync("0.0.0.0:50051", grpc.ServerCredentials.createInsecure(), callback);
  return server;
}
