import express, { type Request, type Response } from "express";

const app = express();

// Vulnerable 1: Direct req.query.next redirect in Express
app.get("/login", (req: Request, res: Response) => {
  res.redirect(req.query.next as string);
});

// Vulnerable 2: Intermediate returnUrl variable without validation
app.get("/logout", (req: Request, res: Response) => {
  const returnUrl = req.query.returnUrl as string;
  res.redirect(returnUrl);
});

// Vulnerable 3: Response.redirect with request parameter
export async function handleRedirect(req: Request) {
  const target = req.query.redirect as string;
  return Response.redirect(target);
}
