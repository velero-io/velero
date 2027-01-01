---
title: "Cluster migration"
layout: docs
---

Velero's backup and restore capabilities make it a valuable tool for migrating your data between clusters. Cluster migration with Velero is based on Velero's [object storage sync](how-velero-works.md#object-storage-sync) functionality, which is responsible for syncing Velero resources from your designated object storage to your cluster. This means that to perform cluster migration with Velero you must point each Velero instance running on clusters involved with the migration to the same cloud object storage location.

This page outlines a cluster migration scenario and some common configurations you will need to start using Velero to begin migrating data.

## Before migrating your cluster

Before migrating you should consider the following,

* Velero does not natively support the migration of persistent volumes snapshots across cloud providers. If you would like to migrate volume data between cloud platforms, enable [File System Backup](file-system-backup.md), which will backup volume contents at the filesystem level.
* Velero doesn't support restoring into a cluster with a lower Kubernetes version than where the backup was taken.
* Migrating workloads across clusters that are not running the same version of Kubernetes might be possible, but some factors need to be considered before migration, including the compatibility of API groups between clusters for each custom resource. If a Kubernetes version upgrade breaks the compatibility of core/native API groups, migrating with Velero will not be possible without first updating the impacted custom resources. For more information about API group versions, please see [EnableAPIGroupVersions](enable-api-group-versions-feature.md).
* The Velero plugin for AWS and Azure does not support migrating data between regions. If you need to do this, you must use [File System Backup](file-system-backup.md).


## Migration Scenario

This scenario uses the [AWS plugin](https://github.com/velero-io/velero-plugin-for-aws) to migrate resources and EBS volume snapshots between two clusters in the same AWS region. Follow the plugin's AWS setup instructions to prepare the S3 bucket and credentials. Use credentials on the destination that can access the source bucket and restore its EBS snapshots.

Choose a supported Velero release and a matching AWS plugin release from the [compatibility matrix](https://github.com/velero-io/velero-plugin-for-aws#compatibility). Use the CLI for the chosen Velero release. In each shell where you run an install command, set these variables to the full version tags, including the leading `v`.

```bash
VELERO_VERSION=vX.Y.Z
AWS_PLUGIN_VERSION=vA.B.C
```

Replace the bucket name, region, and credentials file paths with your own values.

1. On Cluster 1, install Velero with a backup storage location and a volume snapshot location.

    ```bash
    velero install \
        --provider aws \
        --image "velero/velero:${VELERO_VERSION}" \
        --plugins "velero/velero-plugin-for-aws:${AWS_PLUGIN_VERSION}" \
        --bucket velero-migration-demo \
        --secret-file ./aws-credentials-cluster1 \
        --backup-location-config region=us-east-2 \
        --snapshot-location-config region=us-east-2 \
        --wait
    ```

    Run `velero backup-location get` and wait for the `default` location to show `Available`.

1. On Cluster 1, create a backup and wait for it to finish.

    ```bash
    velero backup create migration-backup --wait
    velero backup describe migration-backup
    ```

    Verify that the backup phase is `Completed` before continuing. You can also migrate from a completed [scheduled backup](backup-reference.md#schedule-a-backup) by using its name in the remaining commands.

    The default backup retention period is 30 days. Use `--ttl <DURATION>` when creating the backup if you need to retain it for longer. See [how Velero works](how-velero-works.md#set-a-backup-to-expire).

1. On Cluster 2, install Velero with the same volume snapshot location and skip creating a default backup storage location during installation.

    ```bash
    velero install \
        --provider aws \
        --image "velero/velero:${VELERO_VERSION}" \
        --plugins "velero/velero-plugin-for-aws:${AWS_PLUGIN_VERSION}" \
        --secret-file ./aws-credentials-cluster2 \
        --snapshot-location-config region=us-east-2 \
        --no-default-backup-location \
        --wait
    ```

    Register the source bucket as a read-only backup storage location. This prevents Velero on Cluster 2 from creating or deleting backups through this location.

    ```bash
    velero backup-location create default \
        --provider aws \
        --bucket velero-migration-demo \
        --config region=us-east-2 \
        --access-mode=ReadOnly \
        --default
    ```

    Both installs create a `VolumeSnapshotLocation` named `default`. Velero restores native snapshots by looking up the snapshot location by the name recorded in the backup, so the destination location must have the same name as the source.

    If Velero is already installed on Cluster 2, skip the install command. Use an unused name for the read-only backup storage location and omit `--default`. If the source location uses a bucket prefix, specify it with `--prefix`. For native snapshots, verify that the destination has a volume snapshot location with the same name, provider, and region as the source. If it is missing, create it with the source location's name. For example:

    ```bash
    velero snapshot-location create default --provider aws --config region=us-east-2
    ```

1. On Cluster 2, wait for the backup location to show `Available` and for the source backup to [sync from object storage](how-velero-works.md#object-storage-sync).

    ```bash
    velero backup-location get
    velero backup describe migration-backup
    ```

    The default sync interval is one minute. The Velero server's `--backup-sync-period` flag controls this interval. Confirm that the backup shows the expected storage location and a phase of `Completed`.

1. On Cluster 2, restore the backup and wait for the restore to finish.

    ```bash
    velero restore create migration-restore --from-backup migration-backup --wait
    velero restore describe migration-restore
    ```

    Verify that the restore phase is `Completed`, then check that the expected workloads and persistent volume data are available on Cluster 2.

## Notice
If the two clusters couldn't share the snapshots generated by backup, for example migration from EKS to AKS, then please consider using [the file system backup](file-system-backup.md) or [the snapshot data mover](csi-snapshot-data-movement.md).
