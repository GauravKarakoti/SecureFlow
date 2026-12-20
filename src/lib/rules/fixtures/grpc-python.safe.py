import grpc
from concurrent import futures


class AuthInterceptor(grpc.ServerInterceptor):
    def intercept_service(self, continuation, handler_call_details):
        return continuation(handler_call_details)


def create_client(ca_pem: bytes):
    creds = grpc.ssl_channel_credentials(root_certificates=ca_pem)
    return grpc.secure_channel("payments.internal:443", creds)


def serve(private_key_pem: bytes, cert_chain_pem: bytes):
    server_creds = grpc.ssl_server_credentials([(private_key_pem, cert_chain_pem)])
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=4),
        interceptors=[AuthInterceptor()],
    )
    server.add_secure_port("[::]:443", server_creds)
    return server
