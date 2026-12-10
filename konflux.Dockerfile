FROM brew.registry.redhat.io/rh-osbs/openshift-golang-builder:rhel_9_golang_1.25 AS builder
COPY . /workspace

#######################################################################
#######################################################################
#                                                                     #
#      W     W    AA     RRRR     N   N    III    N   N     GGG       #
#      W     W   A  A    R   R    NN  N     I     NN  N    G          #
#      W  W  W   AAAA    RRRR     N N N     I     N N N    G  GG      #
#       W W W    A  A    R R      N  NN     I     N  NN    G   G      #
#        W W     A  A    R  RR    N   N    III    N   N     GGG       #
#                                                                     #
#  Any changes to the `velero` and `restic` sections below must also  #
#  be reconciled in oadp-mustgather/Dockerfile.in for consistency.    #
#######################################################################
# BEGIN                                                               #
#######################################################################

# velero
WORKDIR /workspace/
ENV GOEXPERIMENT strictfipsruntime
RUN CGO_ENABLED=1 GOOS=linux go build -a -mod=readonly -ldflags '-X github.com/vmware-tanzu/velero/pkg/buildinfo.Version=v1.16.1-OADP' -tags strictfipsruntime -o ./bin/velero ./cmd/velero
RUN CGO_ENABLED=1 GOOS=linux go build -a -mod=readonly -tags strictfipsruntime -o ./bin/velero-restore-helper ./cmd/velero-restore-helper
RUN CGO_ENABLED=1 GOOS=linux go build -a -mod=readonly -tags strictfipsruntime -o ./bin/velero-helper ./cmd/velero-helper

# restic
WORKDIR /workspace/restic/
ENV GOEXPERIMENT strictfipsruntime
RUN CGO_ENABLED=1 GOOS=linux go build -a -mod=readonly -tags strictfipsruntime -o ./bin/restic ./cmd/restic
USER 65534:65534

#######################################################################
# END                                                                 #
#######################################################################

FROM registry.redhat.io/ubi9/ubi:latest
# OADP-9169: reinstall tzdata so /usr/share/zoneinfo is present in the final
# image; the TZ env var is silently ignored otherwise. Keep the reinstall in
# the same RUN as the package installs -- a standalone install line is
# silently dropped by ART's Dockerfile processing during Konflux builds
# (see ART-21639 / OADP-8442). The test fails the build loudly rather than
# shipping an image with a missing zoneinfo database.
RUN dnf -y install less nmap-ncat openssl && dnf -y reinstall tzdata && dnf clean all && test -f /usr/share/zoneinfo/America/New_York
COPY --from=builder /workspace/bin/velero velero
COPY --from=builder /workspace/bin/velero-restore-helper velero-restore-helper
COPY --from=builder /workspace/bin/velero-helper velero-helper
COPY --from=builder /workspace/restic/bin/restic /usr/bin/restic
COPY --from=builder /workspace/LICENSE /licenses/

RUN mkdir -p /home/velero
RUN chmod -R 777 /home/velero

USER 65534:65534
ENV HOME=/home/velero

ENTRYPOINT ["/velero"]

LABEL description="OpenShift API for Data Protection - Velero"
LABEL io.k8s.description="OpenShift API for Data Protection - Velero"
LABEL io.k8s.display-name="OADP Velero"
LABEL io.openshift.tags="migration"
LABEL summary="OpenShift API for Data Protection - Velero"
