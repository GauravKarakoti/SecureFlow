import express, { Request, Response, NextFunction } from "express";

const app = express();

// Vulnerable 1: Exposing err.stack in HTTP response
app.get("/user/:id", async (req: Request, res: Response) => {
  try {
    throw new Error("User lookup failed: record missing");
  } catch (err: any) {
    res.status(500).json({ error: "Failed", stack: err.stack });
  }
});

// Vulnerable 2: Returning raw exception object directly to client
app.post("/checkout", (req: Request, res: Response) => {
  try {
    throw new TypeError("Payment gateway failed to initialize");
  } catch (err) {
    res.status(500).send(err);
  }
});

// Vulnerable 3: Returning raw database error to client
app.get("/items", (req: Request, res: Response) => {
  const dbError: any = new Error("Query execution failed");
  dbError.sqlMessage = "Table 'db.secret_users' doesn't exist";
  res.status(500).json({ error: dbError.sqlMessage });
});

// Vulnerable 4: Hardcoding development mode
app.set("env", "development");

export default app;
