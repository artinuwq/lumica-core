from sqlalchemy import BigInteger, Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, JSON, Numeric, String, Text, UniqueConstraint, text
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from lumica.infra.db import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    telegram_id = Column(String, unique=True, nullable=True)
    phone = Column(String, nullable=True)
    username = Column(String, nullable=True)
    name = Column(String, nullable=True)
    profile_data = Column(JSON, nullable=True)
    status = Column(String, nullable=False, default="unverified", server_default=text("'unverified'"))
    role = Column(String, nullable=False, default="user", server_default=text("'user'"))
    group_id = Column(Integer, ForeignKey("groups.id", ondelete="SET NULL"), nullable=True)

    group = relationship("Group", back_populates="members", foreign_keys=[group_id])

    auth_sessions = relationship(
        "AuthSession",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    auth_identities = relationship(
        "AuthIdentity",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    mini_app_launches = relationship(
        "MiniAppLaunch",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    subscriptions = relationship(
        "Subscription",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    vpn_accounts = relationship(
        "VpnAccount",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    cloud_nodes = relationship(
        "CloudNode",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    cloud_files = relationship(
        "CloudFile",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    cloud_chunks = relationship(
        "CloudChunk",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class TimestampMixin:
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class AuthIdentity(Base, TimestampMixin):
    __tablename__ = "auth_identities"
    __table_args__ = (
        UniqueConstraint("provider", "provider_user_id", name="uq_auth_identities_provider_user_id"),
    )

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    provider = Column(String, nullable=False)
    provider_user_id = Column(String, nullable=False)

    user = relationship("User", back_populates="auth_identities")


class Staff(Base, TimestampMixin):
    __tablename__ = "staff"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    telegram_id = Column(String, nullable=True)

    user = relationship("User")


class AuthSession(Base, TimestampMixin):
    __tablename__ = "auth_sessions"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"))
    init_data = Column(JSON, nullable=True)
    session_token = Column(String, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    user = relationship("User", back_populates="auth_sessions")


class MiniAppLaunch(Base, TimestampMixin):
    __tablename__ = "mini_app_launches"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    url = Column(String, nullable=False)
    payload = Column(JSON, nullable=True)
    status = Column(String, nullable=True)

    user = relationship("User", back_populates="mini_app_launches")


class Subscription(Base, TimestampMixin):
    __tablename__ = "subscriptions"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    status = Column(String, nullable=False, default="active", server_default=text("'active'"))
    access_until = Column(DateTime(timezone=True), nullable=True)
    price_amount = Column(Numeric(10, 2), nullable=True)
    total_price = Column(Numeric(10, 2), nullable=True)
    payload = Column(JSON, nullable=True)
    notes = Column(String, nullable=True)
    payment_id = Column(Integer, ForeignKey("payments.id", ondelete="SET NULL"), nullable=True)
    billing_day = Column(Integer, nullable=True)
    billing_details = Column(Text, nullable=True)
    is_frozen = Column(Boolean, nullable=False, default=False, server_default=text("0"))

    user = relationship("User", back_populates="subscriptions")
    payment = relationship("Payment", back_populates="subscriptions")
    vpn_account_links = relationship(
        "SubscriptionVpnAccount",
        back_populates="subscription",
        cascade="all, delete-orphan",
    )


class VpnAccount(Base, TimestampMixin):
    __tablename__ = "vpn_accounts"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    protocol = Column(String, nullable=False)
    panel_inbound_id = Column(Integer, nullable=True)
    panel_inbound_ref_id = Column(Integer, ForeignKey("panel_inbounds.id", ondelete="SET NULL"), nullable=True)
    identifier = Column(String, nullable=True)
    label = Column(String, nullable=True)
    secret = Column(String, nullable=True)
    purpose = Column(String, nullable=True)
    meta_json = Column("meta", JSON, nullable=True)
    status = Column(String, nullable=False, default="active", server_default=text("'active'"))
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    user = relationship("User", back_populates="vpn_accounts")
    subscription_links = relationship(
        "SubscriptionVpnAccount",
        back_populates="vpn_account",
        cascade="all, delete-orphan",
    )


class SubscriptionVpnAccount(Base, TimestampMixin):
    __tablename__ = "subscription_vpn_accounts"
    __table_args__ = (
        UniqueConstraint("subscription_id", "vpn_account_id", name="uq_subscription_vpn_account"),
    )

    id = Column(Integer, primary_key=True)
    subscription_id = Column(Integer, ForeignKey("subscriptions.id", ondelete="CASCADE"), nullable=False)
    vpn_account_id = Column(Integer, ForeignKey("vpn_accounts.id", ondelete="CASCADE"), nullable=False)

    subscription = relationship("Subscription", back_populates="vpn_account_links")
    vpn_account = relationship("VpnAccount", back_populates="subscription_links")


class PendingBinding(Base, TimestampMixin):
    __tablename__ = "pending_bindings"

    id = Column(Integer, primary_key=True)
    telegram_id = Column(String, nullable=False)
    protocol = Column(String, nullable=False)
    panel_inbound_id = Column(Integer, nullable=False)
    panel_inbound_ref_id = Column(Integer, ForeignKey("panel_inbounds.id", ondelete="SET NULL"), nullable=True)
    identifier = Column(String, nullable=False)
    label = Column(String, nullable=True)
    secret = Column(String, nullable=True)
    meta_json = Column("meta", JSON, nullable=True)
    status = Column(String, nullable=False, default="pending", server_default=text("'pending'"))
    applied_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    applied_at = Column(DateTime(timezone=True), nullable=True)


class VerificationCode(Base, TimestampMixin):
    __tablename__ = "verification_codes"

    id = Column(Integer, primary_key=True)
    code = Column(String(8), nullable=False, unique=True)
    status = Column(String, nullable=False, default="active", server_default=text("'active'"))
    issued_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    used_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    used_at = Column(DateTime(timezone=True), nullable=True)


class UserVerification(Base, TimestampMixin):
    __tablename__ = "user_verifications"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    method = Column(String, nullable=False)
    code_id = Column(Integer, ForeignKey("verification_codes.id", ondelete="SET NULL"), nullable=True)
    approved_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class SubscriptionPlan(Base, TimestampMixin):
    __tablename__ = "subscription_plans"

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    is_active = Column(Integer, nullable=False, default=1, server_default="1")
    base_price = Column(Numeric(10, 2), nullable=True)
    meta_json = Column("meta", JSON, nullable=True)


class SubscriptionItem(Base, TimestampMixin):
    __tablename__ = "subscription_items"

    id = Column(Integer, primary_key=True)
    subscription_id = Column(Integer, ForeignKey("subscriptions.id", ondelete="CASCADE"), nullable=False)
    item_type = Column(String, nullable=False)
    code = Column(String, nullable=False)
    price = Column(Numeric(10, 2), nullable=True)
    quantity = Column(Integer, nullable=False, default=1, server_default="1")
    meta_json = Column("meta", JSON, nullable=True)


class Region(Base, TimestampMixin):
    __tablename__ = "regions"

    id = Column(Integer, primary_key=True)
    code = Column(String(16), nullable=False, unique=True)
    name = Column(String(64), nullable=False)
    is_active = Column(Integer, nullable=False, default=1, server_default="1")


class PanelTemplate(Base, TimestampMixin):
    __tablename__ = "panel_templates"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    protocol = Column(String(32), nullable=False)
    settings = Column(JSON, nullable=True)
    apply_mode = Column(String(16), nullable=False, default="only_auto", server_default=text("'only_auto'"))


class PanelTemplateLink(Base, TimestampMixin):
    __tablename__ = "panel_template_links"

    id = Column(Integer, primary_key=True)
    panel_id = Column(String(36), ForeignKey("panels.id", ondelete="CASCADE"), nullable=False)
    template_id = Column(Integer, ForeignKey("panel_templates.id", ondelete="CASCADE"), nullable=False)
    mode = Column(String(32), nullable=False, default="bind_existing", server_default=text("'bind_existing'"))


class AppSetting(Base, TimestampMixin):
    __tablename__ = "app_settings"

    id = Column(Integer, primary_key=True)
    key = Column(String, nullable=False, unique=True)
    value_json = Column("value", JSON, nullable=True)
    description = Column(String, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class Inbound(Base):
    __tablename__ = "inbounds"

    id = Column(Integer, primary_key=True)
    panel_inbound_id = Column(Integer, nullable=False, unique=True)
    protocol = Column(String, nullable=True)
    port = Column(Integer, nullable=True)
    remark = Column(String, nullable=True)
    listen = Column(String, nullable=True)
    enable = Column(Integer, nullable=False, default=1, server_default="1")
    show_in_app = Column(Integer, nullable=False, default=1, server_default="1")
    stream_settings = Column(JSON, nullable=True)
    settings = Column(JSON, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class PanelSecret(Base, TimestampMixin):
    __tablename__ = "panel_secrets"

    id = Column(String(36), primary_key=True)
    provider = Column(String(32), nullable=False)
    auth_type = Column(String(32), nullable=False)
    ciphertext = Column(Text, nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class Panel(Base, TimestampMixin):
    __tablename__ = "panels"

    id = Column(String(36), primary_key=True)
    name = Column(String(120), nullable=False)
    provider = Column(String(32), nullable=False)
    base_url = Column(String(512), nullable=False)
    auth_type = Column(String(32), nullable=False)
    auth_secret_ref = Column(String(36), ForeignKey("panel_secrets.id", ondelete="CASCADE"), nullable=False)
    is_active = Column(Integer, nullable=False, default=1, server_default="1")
    is_default = Column(Integer, nullable=False, default=0, server_default="0")
    region = Column(String(16), nullable=True)
    region_id = Column(Integer, ForeignKey("regions.id", ondelete="SET NULL"), nullable=True)
    health_status = Column(String(16), nullable=False, default="unknown", server_default=text("'unknown'"))
    last_ok_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(String(500), nullable=True)
    # Адрес подписки панели: {"classic": "https://host:2096/<subPath>/", "json": ..., "manual": bool, ...}
    sub_settings = Column(JSON, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class PanelInbound(Base, TimestampMixin):
    __tablename__ = "panel_inbounds"
    __table_args__ = (
        UniqueConstraint("panel_id", "external_inbound_id", name="uq_panel_inbound_external"),
    )

    id = Column(Integer, primary_key=True)
    panel_id = Column(String(36), ForeignKey("panels.id", ondelete="CASCADE"), nullable=False)
    external_inbound_id = Column(String(64), nullable=False)
    protocol = Column(String(32), nullable=True)
    port = Column(Integer, nullable=True)
    remark = Column(String, nullable=True)
    # Дружелюбное имя подключения для пользователей (в мульти-подписке): «Wi-Fi», «Мобильная сеть»
    display_name = Column(String(64), nullable=True)
    listen = Column(String, nullable=True)
    enabled = Column(Integer, nullable=False, default=1, server_default="1")
    show_in_app = Column(Integer, nullable=False, default=1, server_default="1")
    tag = Column(String(4), nullable=True)
    stream_settings = Column(JSON, nullable=True)
    settings = Column(JSON, nullable=True)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class InboundGroup(Base, TimestampMixin):
    __tablename__ = "inbound_groups"

    id = Column(Integer, primary_key=True)
    key = Column(String(32), nullable=False, unique=True)
    title = Column(String(64), nullable=False)
    visible = Column(Integer, nullable=False, default=1, server_default="1")
    sort = Column(Integer, nullable=False, default=100, server_default="100")
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class InboundGroupMember(Base, TimestampMixin):
    __tablename__ = "inbound_group_members"
    __table_args__ = (
        UniqueConstraint("group_id", "panel_inbound_id", name="uq_group_member"),
    )

    id = Column(Integer, primary_key=True)
    group_id = Column(Integer, ForeignKey("inbound_groups.id", ondelete="CASCADE"), nullable=False)
    panel_inbound_id = Column(Integer, ForeignKey("panel_inbounds.id", ondelete="CASCADE"), nullable=False)
    label = Column(String(120), nullable=True)
    priority = Column(Integer, nullable=False, default=100, server_default="100")
    is_active = Column(Integer, nullable=False, default=1, server_default="1")
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class UserConnection(Base, TimestampMixin):
    __tablename__ = "user_connections"
    __table_args__ = (
        UniqueConstraint("user_id", "group_id", name="uq_user_group_connection"),
    )

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    group_id = Column(Integer, ForeignKey("inbound_groups.id", ondelete="CASCADE"), nullable=False)
    selected_member_id = Column(Integer, ForeignKey("inbound_group_members.id", ondelete="SET NULL"), nullable=True)
    selection_strategy = Column(String(32), nullable=False, default="manual", server_default=text("'manual'"))
    purpose = Column(String(32), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class CloudNode(Base, TimestampMixin):
    __tablename__ = "cloud_nodes"
    __table_args__ = (
        UniqueConstraint("owner_user_id", "parent_id", "name", name="uq_cloud_node_sibling_name"),
    )

    id = Column(Integer, primary_key=True)
    owner_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    parent_id = Column(Integer, ForeignKey("cloud_nodes.id", ondelete="CASCADE"), nullable=True)
    node_type = Column(String, nullable=False)  # folder | file
    name = Column(String, nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    owner = relationship("User", back_populates="cloud_nodes")
    parent = relationship("CloudNode", remote_side=[id], back_populates="children")
    children = relationship("CloudNode", back_populates="parent", cascade="all, delete-orphan")
    file = relationship("CloudFile", back_populates="node", uselist=False, cascade="all, delete-orphan")


class CloudFile(Base, TimestampMixin):
    __tablename__ = "cloud_files"

    id = Column(Integer, primary_key=True)
    node_id = Column(Integer, ForeignKey("cloud_nodes.id", ondelete="CASCADE"), nullable=False, unique=True)
    owner_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    original_name = Column(String, nullable=False)
    extension = Column(String, nullable=True)
    mime_type = Column(String, nullable=True)
    size_bytes = Column(Integer, nullable=False, default=0, server_default="0")
    chunk_size_bytes = Column(Integer, nullable=False, default=0, server_default="0")
    chunk_count = Column(Integer, nullable=False, default=0, server_default="0")
    checksum_sha256 = Column(String, nullable=True)
    status = Column(String, nullable=False, default="uploading", server_default=text("'uploading'"))
    error_text = Column(String, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    node = relationship("CloudNode", back_populates="file")
    owner = relationship("User", back_populates="cloud_files")
    chunks = relationship("CloudChunk", back_populates="file", cascade="all, delete-orphan")


class CloudChunk(Base, TimestampMixin):
    __tablename__ = "cloud_chunks"
    __table_args__ = (
        UniqueConstraint("file_id", "chunk_index", name="uq_cloud_file_chunk_index"),
    )

    id = Column(Integer, primary_key=True)
    file_id = Column(Integer, ForeignKey("cloud_files.id", ondelete="CASCADE"), nullable=False)
    owner_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    chunk_index = Column(Integer, nullable=False)
    size_bytes = Column(Integer, nullable=False)
    checksum_sha256 = Column(String, nullable=True)
    tg_chat_id = Column(String, nullable=False)
    tg_message_id = Column(Integer, nullable=False)
    tg_file_id = Column(String, nullable=False)
    tg_file_unique_id = Column(String, nullable=True)
    status = Column(String, nullable=False, default="uploaded", server_default=text("'uploaded'"))
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    file = relationship("CloudFile", back_populates="chunks")
    owner = relationship("User", back_populates="cloud_chunks")


class Application(Base, TimestampMixin):
    """Заявка на подключение (ТЗ п.4-7). Заявка и клиент - разные сущности:
    user_id ссылается на уже существующего User (создаётся автоматически при
    первом входе через /api/tg/auth), а APPROVED-заявка лишь помечает, что
    администратор одобрил создание клиента с этим тарифом."""

    __tablename__ = "applications"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    full_name = Column(String, nullable=False)
    tariff_id = Column(Integer, ForeignKey("subscription_plans.id", ondelete="SET NULL"), nullable=True)
    needs_proxy = Column(Integer, nullable=False, default=0, server_default="0")
    extra_info = Column(Text, nullable=True)
    status = Column(String, nullable=False, default="new", server_default=text("'new'"))
    reviewed_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    review_note = Column(String, nullable=True)

    user = relationship("User", foreign_keys=[user_id])
    reviewer = relationship("User", foreign_keys=[reviewed_by])
    tariff = relationship("SubscriptionPlan")


class Group(Base, TimestampMixin):
    """Группа (не только «семья» - объединение пользователей вообще, для
    будущих сценариев: команды поддержки, реселлеры, корп. аккаунты).
    Создаётся/переименовывается/удаляется только системным админом -
    состав формируется вручную, без self-service приглашений."""

    __tablename__ = "groups"

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=True)
    admin_user_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL", use_alter=True, name="fk_groups_admin_user_id"), nullable=True
    )

    admin = relationship("User", foreign_keys=[admin_user_id])
    members = relationship("User", back_populates="group", foreign_keys="User.group_id")


class Payment(Base, TimestampMixin):
    """Ручной платёж (перевод на карту), ТЗ п.9. Может покрывать одну
    подписку (обычный клиент) или несколько сразу (групповой платёж -
    платит только администратор группы за всех участников разом). Какие
    именно подписки покрывает платёж - определяется через
    Subscription.payment_id, а не наоборот, поэтому 1 платёж <-> N
    подписок работает без отдельной M:N таблицы."""

    __tablename__ = "payments"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    group_id = Column(Integer, ForeignKey("groups.id", ondelete="SET NULL"), nullable=True)
    amount = Column(Numeric(10, 2), nullable=False)
    status = Column(String, nullable=False, default="pending", server_default=text("'pending'"))
    confirmed_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    confirmed_at = Column(DateTime(timezone=True), nullable=True)
    reject_reason = Column(String, nullable=True)

    user = relationship("User", foreign_keys=[user_id])
    group = relationship("Group")
    confirmer = relationship("User", foreign_keys=[confirmed_by])
    subscriptions = relationship("Subscription", back_populates="payment")


class PaymentRequest(Base, TimestampMixin):
    """Monthly payment attempt, independent of the legacy checkout flow."""

    __tablename__ = "payment_requests"

    id = Column(Integer, primary_key=True)
    subscription_id = Column(Integer, ForeignKey("subscriptions.id", ondelete="CASCADE"), nullable=False)
    subscription_ids = Column(JSON, nullable=True)
    payer_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    amount = Column(Numeric(10, 2), nullable=True)
    status = Column(String(20), nullable=False, default="pending", server_default=text("'pending'"))
    receipt_file_id = Column(String(256), nullable=True)
    operator_chat_id = Column(String(64), nullable=True)
    operator_message_id = Column(Integer, nullable=True)
    reviewed_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)

    subscription = relationship("Subscription")
    payer = relationship("User", foreign_keys=[payer_user_id])
    reviewer = relationship("User", foreign_keys=[reviewed_by])


class UserAuditEvent(Base, TimestampMixin):
    __tablename__ = "user_audit_events"

    id = Column(Integer, primary_key=True)
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    subject_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(64), nullable=False)
    changes = Column(JSON, nullable=True)

    actor = relationship("User", foreign_keys=[actor_user_id])
    subject = relationship("User", foreign_keys=[subject_user_id])


class NotificationLog(Base, TimestampMixin):
    """Простой лог отправленных напоминаний - только для идемпотентности
    (не слать одно и то же дважды за день). Без очередей/ретраев - прямая
    синхронная отправка через services/notifications.py."""

    __tablename__ = "notification_log"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    key = Column(String, nullable=False)
    success = Column(Integer, nullable=False, default=1, server_default="1")

    user = relationship("User")

    __table_args__ = (UniqueConstraint("user_id", "key", name="uq_notification_log_user_key"),)


class BulkLink(Base, TimestampMixin):
    """Секретная ссылка на Bulk-подписку пользователя (токен = credential)."""

    __tablename__ = "bulk_links"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token = Column(String(64), nullable=False, unique=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)


class BulkSourceCache(Base, TimestampMixin):
    """Последний успешный снимок одной исходной подписки пользователя."""

    __tablename__ = "bulk_source_cache"
    __table_args__ = (UniqueConstraint("user_id", "source_key", name="uq_bulk_source_user_key"),)

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    source_key = Column(String(32), nullable=False)
    server_id = Column(String(36), nullable=True)
    links = Column(JSON, nullable=False)
    fetched_at = Column(DateTime(timezone=True), nullable=False)
    failures = Column(Integer, nullable=False, default=0, server_default="0")


class ServerLoadSample(Base):
    """Точечный замер панели: только реально доступные метрики 3x-ui."""

    __tablename__ = "server_load_samples"
    __table_args__ = (Index("ix_server_load_samples_panel_time", "panel_id", "sampled_at"),)

    id = Column(Integer, primary_key=True)
    panel_id = Column(String(36), ForeignKey("panels.id", ondelete="CASCADE"), nullable=False)
    sampled_at = Column(DateTime(timezone=True), nullable=False)
    ok = Column(Boolean, nullable=False, default=False)
    cpu_pct = Column(Float, nullable=True)
    mem_pct = Column(Float, nullable=True)
    net_up_bps = Column(Float, nullable=True)
    net_down_bps = Column(Float, nullable=True)
    tcp_count = Column(Integer, nullable=True)
    udp_count = Column(Integer, nullable=True)
    online_clients = Column(Integer, nullable=True)


class UserServerPriority(Base, TimestampMixin):
    """Персональный порядок серверов пользователя: position 0 = Primary."""

    __tablename__ = "user_server_priority"
    __table_args__ = (UniqueConstraint("user_id", "panel_id", name="uq_user_server_priority"),)

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    panel_id = Column(String(36), ForeignKey("panels.id", ondelete="CASCADE"), nullable=False)
    position = Column(Integer, nullable=False)
    pinned = Column(Boolean, nullable=False, default=False, server_default=text("0"))
    primary_since = Column(DateTime(timezone=True), nullable=True)


class ServerAssignmentEvent(Base, TimestampMixin):
    """Журнал изменений назначений: кто, куда и почему (assigned/moved/reordered)."""

    __tablename__ = "server_assignment_events"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    action = Column(String(16), nullable=False)
    reason = Column(String(16), nullable=False)
    from_panel = Column(String(36), nullable=True)
    to_panel = Column(String(36), nullable=True)
class Device(Base):
    """Устройство после объединения записей."""
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    auto_merged = Column(Boolean, nullable=False, default=False, server_default=text("0"))


class DeviceRecord(Base):
    """Сырая запись: один HWID на одном источнике (панель или мультиподписка)."""
    __tablename__ = "device_records"
    __table_args__ = (UniqueConstraint("user_id", "source", "fingerprint", name="uq_device_record"),)

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    source = Column(String(128), nullable=False)
    fingerprint = Column(String(64), nullable=False)
    app = Column(String(32), nullable=True)
    user_agent = Column(String(512), nullable=True)
    device_os = Column(String(512), nullable=True)
    os_version = Column(String(512), nullable=True)
    device_model = Column(String(512), nullable=True)
    ips = Column(JSON, nullable=True)
    first_seen = Column(BigInteger, nullable=False)
    last_seen = Column(BigInteger, nullable=False)


class DeviceSplit(Base):
    """Два отпечатка, которые админ разделил вручную."""
    __tablename__ = "device_splits"
    __table_args__ = (UniqueConstraint("user_id", "fingerprint_a", "fingerprint_b", name="uq_device_split"),)

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    fingerprint_a = Column(String(64), nullable=False)
    fingerprint_b = Column(String(64), nullable=False)


# ------------------------------------------------------------------ веб-поддержка

class SupportCredential(Base, TimestampMixin):
    __tablename__ = "support_credentials"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True)
    support_id = Column(String, nullable=False, unique=True)
    key_hash = Column(String, nullable=False)  # Argon2id
    key_enc = Column(String, nullable=True)  # Fernet; нужен для повторного показа в Telegram


class WebSession(Base, TimestampMixin):
    """Сессия сайта поддержки. Отдельна от AuthSession и не даёт доступа к API Mini App."""
    __tablename__ = "web_sessions"

    id = Column(Integer, primary_key=True)
    token_hash = Column(String, nullable=False, unique=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    guest_ticket_id = Column(Integer, ForeignKey("support_tickets.id", ondelete="CASCADE"), nullable=True)
    method = Column(String, nullable=False)  # telegram | support_key | claim | guest
    mfa_at = Column(DateTime(timezone=True), nullable=True)
    webauthn_challenge = Column(String(128), nullable=True)
    webauthn_purpose = Column(String(24), nullable=True)
    webauthn_expires_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)


class SupportTicket(Base, TimestampMixin):
    __tablename__ = "support_tickets"
    __table_args__ = (Index("ix_support_tickets_user", "user_id"), Index("ix_support_tickets_status", "status"))

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    subject = Column(String, nullable=False)
    status = Column(String, nullable=False, default="open")
    priority = Column(String, nullable=False, default="normal")
    is_guest = Column(Boolean, nullable=False, default=False, server_default=text("0"))
    guest_name = Column(String, nullable=True)
    guest_email = Column(String, nullable=True)
    guest_telegram = Column(String, nullable=True)  # только для поиска, владение не подтверждает
    device = Column(String, nullable=True)
    guest_code_hash = Column(String, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class SupportMessage(Base, TimestampMixin):
    __tablename__ = "support_messages"
    __table_args__ = (Index("ix_support_messages_ticket", "ticket_id"),)

    id = Column(Integer, primary_key=True)
    ticket_id = Column(Integer, ForeignKey("support_tickets.id", ondelete="CASCADE"), nullable=False)
    author_type = Column(String, nullable=False)  # user | guest | admin
    author_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    body = Column(Text, nullable=False)


class SupportAttachment(Base, TimestampMixin):
    __tablename__ = "support_attachments"

    id = Column(Integer, primary_key=True)
    message_id = Column(Integer, ForeignKey("support_messages.id", ondelete="CASCADE"), nullable=False)
    filename = Column(String, nullable=False)
    content_type = Column(String, nullable=False)
    size = Column(Integer, nullable=False)
    storage_name = Column(String, nullable=False)


class AdminMfa(Base, TimestampMixin):
    __tablename__ = "admin_mfa"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True)
    secret_enc = Column(String, nullable=False)
    confirmed = Column(Boolean, nullable=False, default=False, server_default=text("0"))
    last_step = Column(Integer, nullable=False, default=0, server_default=text("0"))


class AdminPasskey(Base, TimestampMixin):
    """Публичный ключ WebAuthn администратора; приватный ключ остаётся у аутентификатора."""
    __tablename__ = "admin_passkeys"
    __table_args__ = (Index("ix_admin_passkeys_user", "user_id"),)

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    credential_id = Column(String(1024), nullable=False, unique=True)
    public_key = Column(Text, nullable=False)
    sign_count = Column(BigInteger, nullable=False, default=0, server_default=text("0"))
    transports = Column(JSON, nullable=True)
    device_type = Column(String(32), nullable=True)
    backed_up = Column(Boolean, nullable=False, default=False, server_default=text("0"))
    name = Column(String(120), nullable=False, default="Passkey", server_default=text("'Passkey'"))
    last_used_at = Column(DateTime(timezone=True), nullable=True)


class AccountClaim(Base, TimestampMixin):
    """Одноразовый код: владелец старой подписки получает доступ после ручной проверки."""
    __tablename__ = "account_claims"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    code_hash = Column(String, nullable=False, unique=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)


class AdminAuditLog(Base, TimestampMixin):
    __tablename__ = "admin_audit_log"

    id = Column(Integer, primary_key=True)
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String, nullable=False)
    target = Column(String, nullable=True)
    details = Column(JSON, nullable=True)
    ip = Column(String, nullable=True)
