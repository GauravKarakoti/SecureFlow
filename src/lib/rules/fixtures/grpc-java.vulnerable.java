import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Server;
import io.grpc.ServerBuilder;

public class BillingGrpcConfig {
  public ManagedChannel createChannel() {
    return ManagedChannelBuilder.forAddress("billing.internal", 50051)
        .usePlaintext()
        .build();
  }

  public Server createServer() {
    return ServerBuilder.forPort(9090)
        .build();
  }
}
