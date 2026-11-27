package com.trustguard;

import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.test.context.ContextConfigurationAttributes;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.ContextCustomizerFactory;
import org.springframework.test.context.MergedContextConfiguration;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * Gives every Spring Boot test context using ddl-auto=create-drop an isolated temporary
 * audit checkpoint directory so separate in-memory H2 databases never share checkpoint state.
 */
public class TestAuditCheckpointIsolationCustomizerFactory implements ContextCustomizerFactory {

    @Override
    public ContextCustomizer createContextCustomizer(
            Class<?> testClass,
            List<ContextConfigurationAttributes> configAttributes
    ) {
        return new AuditCheckpointIsolationCustomizer();
    }

    private static final class AuditCheckpointIsolationCustomizer implements ContextCustomizer {

        @Override
        public void customizeContext(ConfigurableApplicationContext context, MergedContextConfiguration mergedConfig) {
            ConfigurableEnvironment env = context.getEnvironment();
            String explicitDir = env.getProperty("trustguard.audit.checkpoint-dir", "");
            String ddlAuto = env.getProperty("spring.jpa.hibernate.ddl-auto", "");
            if (!explicitDir.isBlank() || !"create-drop".equalsIgnoreCase(ddlAuto)) {
                return;
            }
            Path isolatedDir;
            try {
                Path root = Path.of("./target/test-audit-checkpoints").toAbsolutePath().normalize();
                Files.createDirectories(root);
                isolatedDir = Files.createDirectories(root.resolve("ctx-" + UUID.randomUUID()));
            } catch (IOException ex) {
                throw new IllegalStateException("Unable to create isolated test audit checkpoint directory", ex);
            }

            TestPropertyValues.of("trustguard.audit.checkpoint-dir=" + isolatedDir).applyTo(context);
            context.addApplicationListener((ContextClosedEvent event) -> deleteRecursivelyQuietly(isolatedDir));
        }

        private static void deleteRecursivelyQuietly(Path dir) {
            if (dir == null || !Files.exists(dir)) {
                return;
            }
            try (Stream<Path> walk = Files.walk(dir)) {
                walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException ignored) {
                    }
                });
            } catch (IOException ignored) {
            }
        }

        @Override
        public boolean equals(Object obj) {
            return obj != null && obj.getClass() == getClass();
        }

        @Override
        public int hashCode() {
            return getClass().hashCode();
        }
    }
}
