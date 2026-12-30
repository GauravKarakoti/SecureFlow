import {
  CognitoIdentityProviderClient,
  AdminInitiateAuthCommand,
} from "@aws-sdk/client-cognito-identity-provider";

const cognito = new CognitoIdentityProviderClient({ region: "us-east-1" });
export const COGNITO_CLIENT_SECRET = "c0gN1t0AppClientSecret9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC";
