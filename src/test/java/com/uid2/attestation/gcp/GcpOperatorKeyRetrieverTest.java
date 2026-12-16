package com.uid2.attestation.gcp;

import com.google.api.gax.grpc.GrpcStatusCode;
import com.google.api.gax.rpc.ApiException;
import com.google.api.gax.rpc.ApiExceptionFactory;
import com.google.cloud.secretmanager.v1.SecretManagerServiceClient;
import com.google.cloud.secretmanager.v1.SecretManagerServiceSettings;
import com.google.cloud.secretmanager.v1.SecretVersionName;
import com.uid2.enclave.OperatorKeyRetrievalException;
import com.uid2.enclave.OperatorKeyRetrievalException.Reason;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class GcpOperatorKeyRetrieverTest {

    @Test(expected = IllegalArgumentException.class)
    public void testIllegalInput_Null(){
        var sut = new GcpOperatorKeyRetriever(null);
    }

    @Test(expected = IllegalArgumentException.class)
    public void testIllegalInput_Empty(){
        var sut = new GcpOperatorKeyRetriever("");
    }

    @Test(expected = IllegalArgumentException.class)
    public void testIllegalInput_BadFormat(){
        var sut = new GcpOperatorKeyRetriever("projects/123/secrets/s1");
    }

    @Test()
    public void testIllegalInput_GoodFormat(){
        var sut = new GcpOperatorKeyRetriever("projects/123/secrets/s1/versions/v1");
    }

    @Test
    public void mapsSecretAccessFailures() {
        assertAccessFailure(Status.NOT_FOUND, Reason.NOT_FOUND, "Secret Manager projects/123/secrets/s1/versions/v1");
        assertAccessFailure(Status.PERMISSION_DENIED, Reason.PERMISSION_DENIED, "io.grpc.StatusRuntimeException: PERMISSION_DENIED");
        assertAccessFailure(Status.UNAUTHENTICATED, Reason.PERMISSION_DENIED, "io.grpc.StatusRuntimeException: UNAUTHENTICATED");
    }

    private void assertAccessFailure(Status status, Reason reason, String message) {
        var cause = apiException(status);
        var error = assertThrows(OperatorKeyRetrievalException.class, () -> retrieveWithFailure(cause));
        assertEquals(reason, error.getReason());
        assertEquals(message, error.getMessage());
        assertSame(cause, error.getCause());
    }

    @Test
    public void rethrowsOtherApiFailures() {
        var cause = apiException(Status.UNAVAILABLE);
        assertSame(cause, assertThrows(ApiException.class, () -> retrieveWithFailure(cause)));
    }

    private ApiException apiException(Status status) {
        return ApiExceptionFactory.createException(new StatusRuntimeException(status), GrpcStatusCode.of(status.getCode()), false);
    }

    private void retrieveWithFailure(ApiException cause) {
        var client = mock(SecretManagerServiceClient.class);
        when(client.accessSecretVersion(any(SecretVersionName.class))).thenThrow(cause);
        try (var factory = mockStatic(SecretManagerServiceClient.class)) {
            factory.when(() -> SecretManagerServiceClient.create(any(SecretManagerServiceSettings.class))).thenReturn(client);
            new GcpOperatorKeyRetriever("projects/123/secrets/s1/versions/v1").retrieve();
        }
    }

    @Test
    public void mapsMissingCredentials() {
        var cause = new IOException("Missing credentials");
        var builder = SecretManagerServiceSettings.newBuilder();
        builder.setCredentialsProvider(() -> { throw cause; });
        try (var settings = mockStatic(SecretManagerServiceSettings.class)) {
            settings.when(SecretManagerServiceSettings::newBuilder).thenReturn(builder);
            var retriever = new GcpOperatorKeyRetriever("projects/123/secrets/s1/versions/v1");
            var error = assertThrows(OperatorKeyRetrievalException.class, retriever::retrieve);
            assertEquals(Reason.PERMISSION_DENIED, error.getReason());
            assertEquals("Missing credentials", error.getMessage());
            assertSame(cause, error.getCause());
        }
    }

    @Test
    public void doesNotClassifyClientSetupFailureAsPermissionDenied() {
        var cause = new IOException("Channel setup failed");
        try (var factory = mockStatic(SecretManagerServiceClient.class)) {
            factory.when(() -> SecretManagerServiceClient.create(any(SecretManagerServiceSettings.class))).thenThrow(cause);
            var retriever = new GcpOperatorKeyRetriever("projects/123/secrets/s1/versions/v1");
            var error = assertThrows(RuntimeException.class, retriever::retrieve);
            assertFalse(error instanceof OperatorKeyRetrievalException);
            assertSame(cause, error.getCause());
        }
    }
}
