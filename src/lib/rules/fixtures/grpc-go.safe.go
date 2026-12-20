package grpcservice

import (
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func dialOrders(certFile string) (*grpc.ClientConn, error) {
	creds, err := credentials.NewClientTLSFromFile(certFile, "")
	if err != nil {
		return nil, err
	}
	return grpc.NewClient("orders.internal:443", grpc.WithTransportCredentials(creds))
}

func newOrdersServer(certFile string, keyFile string, authInterceptor grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	creds, err := credentials.NewServerTLSFromFile(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return grpc.NewServer(
		grpc.Creds(creds),
		grpc.UnaryInterceptor(authInterceptor),
	), nil
}
