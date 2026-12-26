import http from "node:http";
import { Server } from "socket.io";

const ALLOWED_ORIGINS = ["https://app.example.com"];
const httpServer = http.createServer();

export const io = new Server(httpServer, {
  cors: { origin: ALLOWED_ORIGINS, credentials: true },
});

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) {
    return next(new Error("Unauthorized"));
  }
  return next();
});
