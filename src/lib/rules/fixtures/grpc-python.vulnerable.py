import grpc
from concurrent import futures


def create_client():
    return grpc.insecure_channel("payments.internal:50051")


def serve():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    server.add_insecure_port("[::]:50051")
    return server
