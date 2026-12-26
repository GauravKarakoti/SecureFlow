import http from "node:http";
import { Server } from "socket.io";

const httpServer = http.createServer();
export const io = new Server(httpServer, {
  cors: { origin: "*" },
});
