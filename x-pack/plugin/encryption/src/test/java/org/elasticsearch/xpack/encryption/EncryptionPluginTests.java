/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.encryption;

import org.elasticsearch.ElasticsearchException;
import org.elasticsearch.client.internal.Client;
import org.elasticsearch.cluster.ClusterName;
import org.elasticsearch.cluster.ClusterState;
import org.elasticsearch.cluster.metadata.Metadata;
import org.elasticsearch.cluster.metadata.ProjectMetadata;
import org.elasticsearch.cluster.node.DiscoveryNode;
import org.elasticsearch.cluster.node.DiscoveryNodeRole;
import org.elasticsearch.cluster.node.DiscoveryNodeUtils;
import org.elasticsearch.cluster.node.DiscoveryNodes;
import org.elasticsearch.cluster.project.DefaultProjectResolver;
import org.elasticsearch.cluster.service.ClusterService;
import org.elasticsearch.common.io.stream.BytesStreamOutput;
import org.elasticsearch.common.io.stream.NamedWriteableAwareStreamInput;
import org.elasticsearch.common.io.stream.NamedWriteableRegistry;
import org.elasticsearch.common.io.stream.StreamInput;
import org.elasticsearch.common.settings.ClusterSettings;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.common.util.concurrent.EsExecutors;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.features.FeatureService;
import org.elasticsearch.monitor.NodeHealthService;
import org.elasticsearch.monitor.StatusInfo;
import org.elasticsearch.node.NodeRoleSettings;
import org.elasticsearch.plugins.Plugin;
import org.elasticsearch.test.ESTestCase;
import org.elasticsearch.threadpool.ThreadPool;
import org.elasticsearch.xcontent.ToXContent;
import org.elasticsearch.xpack.encryption.ProjectEncryptionKeyMetadata.KeyEntry;
import org.junit.Before;

import java.io.IOException;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.hamcrest.Matchers.containsString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The join validator and health check, which keep a node that can't persist the key out of a cluster that has one, and secure settings
 * reloads. The cluster service and plugin services are mocked, since only the cluster state they return matters here.
 */
public class EncryptionPluginTests extends ESTestCase {

    private final DiscoveryNode localNode = DiscoveryNodeUtils.create("local");
    private final DiscoveryNode otherNode = DiscoveryNodeUtils.create("other");
    private final AtomicReference<ClusterState> state = new AtomicReference<>();
    private EncryptionPlugin plugin;

    @Before
    public void createPlugin() {
        state.set(stateWith(null));
        plugin = new EncryptionPlugin(Settings.EMPTY);
        plugin.createComponents(pluginServices());
    }

    public void testNodeWithoutPasswordCannotJoinOnceKeyIsInstalled() {
        state.set(stateWith(key()));
        IllegalStateException e = expectThrows(IllegalStateException.class, () -> plugin.getJoinValidator().accept(localNode, state.get()));
        assertThat(e.getMessage(), containsString("this node cannot join the cluster: the cluster uses a cluster state encryption key"));

        plugin.reload(EncryptionIntegTestUtils.passwordSettings("v1", "test-password-fips"));
        plugin.getJoinValidator().accept(localNode, state.get());
    }

    public void testNodeWithoutPasswordJoinsWhileThereIsNoUsableKey() {
        plugin.getJoinValidator().accept(localNode, stateWith(null));
        plugin.getJoinValidator()
            .accept(
                localNode,
                stateWith(
                    ProjectEncryptionKeyMetadata.degraded(
                        "k1",
                        "v1",
                        TestPekEncryption.NO_OP,
                        "no",
                        new ProjectEncryptionKeyMetadata.DegradedBlobHolder()
                    )
                )
            );
    }

    /** The master runs the join validators too, for the joining node, which its own settings say nothing about. */
    public void testJoinValidatorIgnoresOtherNodes() {
        plugin.getJoinValidator().accept(otherNode, stateWith(key()));
    }

    /**
     * Before the cluster has a key, a node can't reload its password away, since the master may install a key as soon as the node has
     * reported that it can persist it.
     */
    public void testPasswordCannotBeReloadedAwayBeforeKeyIsInstalled() {
        plugin.reload(EncryptionIntegTestUtils.passwordSettings("v1", "test-password-fips"));
        IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> plugin.reload(Settings.EMPTY));
        assertThat(e.getMessage(), containsString("keeping the previous settings"));

        // it still has the password, so it can join a cluster with a key
        plugin.getJoinValidator().accept(localNode, stateWith(key()));
    }

    public void testNodeIsUnhealthyAfterFailingToPersistKeyUntilItHasPassword() throws IOException {
        NodeHealthService health = plugin.getNodeHealthService();
        assertEquals(StatusInfo.Status.HEALTHY, health.getHealth().getStatus());

        ProjectEncryptionKeyMetadata received = receivedByThisNode(key());
        ToXContent.Params gatewayParams = new ToXContent.MapParams(Map.of(Metadata.CONTEXT_MODE_PARAM, Metadata.CONTEXT_MODE_GATEWAY));
        expectThrows(ElasticsearchException.class, () -> received.toXContentChunked(gatewayParams));
        StatusInfo unhealthy = health.getHealth();
        assertEquals(StatusInfo.Status.UNHEALTHY, unhealthy.getStatus());
        assertThat(unhealthy.getInfo(), containsString(ProjectEncryptionKeyPasswordSettings.ACTIVE_PASSWORD_ID_KEY));

        plugin.reload(EncryptionIntegTestUtils.passwordSettings("v1", "test-password-fips"));
        assertEquals(StatusInfo.Status.HEALTHY, health.getHealth().getStatus());
    }

    /** A node that doesn't persist cluster state, such as a coordinating-only node, needs no password, so it can reload it away. */
    public void testPasswordCanBeReloadedAwayOnNodeThatDoesNotPersistClusterState() {
        plugin = new EncryptionPlugin(Settings.builder().putList(NodeRoleSettings.NODE_ROLES_SETTING.getKey()).build());
        plugin.createComponents(pluginServices());
        assertNull(plugin.getJoinValidator());
        assertNull(plugin.getNodeHealthService());

        plugin.reload(EncryptionIntegTestUtils.passwordSettings("v1", "test-password-fips"));
        plugin.reload(Settings.EMPTY);
    }

    /** On stateless with the password in cluster secrets, the reload is the cluster secrets being applied, which the node follows. */
    public void testPasswordCanBeReloadedAwayWhenPasswordsComeFromClusterSecrets() throws IOException {
        plugin = new EncryptionPlugin(
            Settings.builder()
                .put(DiscoveryNode.STATELESS_ENABLED_SETTING_NAME, true)
                .putList(NodeRoleSettings.NODE_ROLES_SETTING.getKey(), DiscoveryNodeRole.MASTER_ROLE.roleName())
                .build()
        );
        plugin.createComponents(pluginServices());
        plugin.reload(EncryptionIntegTestUtils.passwordSettings("v1", "test-password-fips"));
        expectThrows(IllegalArgumentException.class, () -> plugin.reload(Settings.EMPTY));

        state.set(
            EncryptionIntegTestUtils.withClusterSecrets(state.get(), ProjectEncryptionKeyPasswordSettings.ACTIVE_PASSWORD_ID_KEY, "v1")
        );
        plugin.reload(Settings.EMPTY);
    }

    /** Reads {@code key} as this node does from a publication, so that it wraps the key with this node's password. */
    private ProjectEncryptionKeyMetadata receivedByThisNode(ProjectEncryptionKeyMetadata key) throws IOException {
        NamedWriteableRegistry registry = new NamedWriteableRegistry(plugin.getNamedWriteables());
        try (BytesStreamOutput out = new BytesStreamOutput()) {
            out.writeNamedWriteable(key);
            try (StreamInput in = new NamedWriteableAwareStreamInput(out.bytes().streamInput(), registry)) {
                return (ProjectEncryptionKeyMetadata) in.readNamedWriteable(Metadata.ProjectCustom.class);
            }
        }
    }

    private static ProjectEncryptionKeyMetadata key() {
        byte[] bytes = new byte[PasswordBasedEncryption.PEK_LENGTH_BYTES];
        random().nextBytes(bytes);
        return new ProjectEncryptionKeyMetadata(Map.of("k1", new KeyEntry(bytes, 0L)), "k1", "v1", Map.of(), TestPekEncryption.NO_OP);
    }

    private ClusterState stateWith(ProjectEncryptionKeyMetadata pek) {
        ProjectMetadata.Builder project = ProjectMetadata.builder(Metadata.DEFAULT_PROJECT_ID);
        if (pek != null) {
            project.putCustom(ProjectEncryptionKeyMetadata.TYPE, pek);
        }
        return ClusterState.builder(ClusterName.DEFAULT)
            .metadata(Metadata.builder().put(project.build()).build())
            .nodes(DiscoveryNodes.builder().add(localNode).add(otherNode).localNodeId(localNode.getId()).masterNodeId(otherNode.getId()))
            .build();
    }

    private Plugin.PluginServices pluginServices() {
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenAnswer(invocation -> state.get());
        when(clusterService.localNode()).thenReturn(localNode);
        when(clusterService.getSettings()).thenReturn(Settings.EMPTY);
        when(clusterService.getClusterSettings()).thenReturn(
            new ClusterSettings(Settings.EMPTY, Set.of(ProjectEncryptionKeyPasswordSettings.ENCRYPTION_REQUIRED))
        );
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.generic()).thenReturn(EsExecutors.DIRECT_EXECUTOR_SERVICE);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));

        Plugin.PluginServices services = mock(Plugin.PluginServices.class);
        when(services.clusterService()).thenReturn(clusterService);
        when(services.threadPool()).thenReturn(threadPool);
        when(services.projectResolver()).thenReturn(DefaultProjectResolver.INSTANCE);
        when(services.featureService()).thenReturn(mock(FeatureService.class));
        when(services.client()).thenReturn(mock(Client.class));
        return services;
    }
}
