import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.ServerInterceptor;
import java.io.File;

public class BillingGrpcConfig {
  public ManagedChannel createChannel() {
    return ManagedChannelBuilder.forAddress("billing.internal", 443)
        .useTransportSecurity()
        .build();
  }

  public Server createServer(File certChain, File privateKey, ServerInterceptor authInterceptor) {
    return ServerBuilder.forPort(443)
        .useTransportSecurity(certChain, privateKey)
        .intercept(authInterceptor)
        .build();
  }
}
