import express, { Request, Response, NextFunction } from "express";
import crypto from "crypto";

const app = express();
const logger = console;

// Safe 1: Logging error details server-side and returning generic error message with error ID
app.get("/user/:id", async (req: Request, res: Response) => {
  const errorId = crypto.randomUUID();
  try {
    throw new Error("User lookup failed: record missing");
  } catch (err: any) {
    logger.error("User lookup failed", { errorId, stack: err.stack });
    res.status(500).json({
      message: "Internal Server Error",
      errorId,
    });
  }
});

// Safe 2: Server-side logging of exception object, returning opaque message
app.post("/checkout", (req: Request, res: Response) => {
  const errorId = crypto.randomUUID();
  try {
    throw new TypeError("Payment gateway failed to initialize");
  } catch (err) {
    logger.error("Checkout failure", { errorId, err });
    res.status(500).json({
      error: "An unexpected error occurred processing your payment",
      errorId,
    });
  }
});

// Safe 3: Sanitized database error handling
app.get("/items", (req: Request, res: Response) => {
  const errorId = crypto.randomUUID();
  const dbError: any = new Error("Query execution failed");
  dbError.sqlMessage = "Table 'db.secret_users' doesn't exist";
  logger.error("Database query failed", { errorId, dbError });
  res.status(500).json({
    error: "Failed to retrieve items",
    errorId,
  });
});

export default app;
