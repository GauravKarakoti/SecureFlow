import { CognitoIdentityProviderClient } from "@aws-sdk/client-cognito-identity-provider";

export const cognitoConfig = {
  region: "us-east-1",
  userPoolId: "us-east-1_AbCdEf123",
  clientId: "7p9k2m4q6s8u0w2y4a6c8e0g2i",
  clientSecret: process.env.COGNITO_CLIENT_SECRET ?? "",
};
