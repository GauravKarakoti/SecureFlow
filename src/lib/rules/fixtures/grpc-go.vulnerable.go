package grpcservice

import "google.golang.org/grpc"

func dialOrders() (*grpc.ClientConn, error) {
	return grpc.Dial("orders.internal:50051", grpc.WithInsecure())
}

func newOrdersServer() *grpc.Server {
	return grpc.NewServer()
}
