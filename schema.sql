SET XACT_ABORT ON;
BEGIN TRY
  BEGIN TRANSACTION;

  IF OBJECT_ID(N'dbo.products', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.products (
      id varchar(30) NOT NULL CONSTRAINT PK_products PRIMARY KEY,
      name varchar(120) NOT NULL,
      description varchar(500) NOT NULL,
      image nvarchar(max) NOT NULL CONSTRAINT DF_products_image DEFAULT N'',
      price_cents int NOT NULL CHECK (price_cents > 0),
      stock_quantity int NOT NULL CONSTRAINT DF_products_stock DEFAULT 0 CHECK (stock_quantity >= 0),
      active bit NOT NULL CONSTRAINT DF_products_active DEFAULT 1,
      created_at datetime2(3) NOT NULL CONSTRAINT DF_products_created DEFAULT SYSUTCDATETIME(),
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_products_updated DEFAULT SYSUTCDATETIME()
    );
  END;

  IF OBJECT_ID(N'dbo.staff_admins', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.staff_admins (
      admin_id varchar(40) NOT NULL CONSTRAINT PK_staff_admins PRIMARY KEY
        CHECK (LEN(admin_id) BETWEEN 6 AND 40 AND admin_id NOT LIKE '%[^A-Z0-9._@-]%'),
      display_name varchar(80) NOT NULL,
      role varchar(40) NOT NULL CHECK (role IN ('website_management', 'delivery_management', 'staff_management', 'top_management')),
      email varchar(254),
      cell_number varchar(30),
      age smallint CHECK (age IS NULL OR age BETWEEN 18 AND 120),
      login_pin_hash char(64),
      password_reset_required bit NOT NULL CONSTRAINT DF_staff_password_reset DEFAULT 0,
      password_hash varchar(200),
      activation_pin_hash char(64),
      activation_expires_at datetime2(3),
      reset_pin_hash char(64),
      reset_expires_at datetime2(3),
      active bit NOT NULL CONSTRAINT DF_staff_active DEFAULT 1,
      created_at datetime2(3) NOT NULL CONSTRAINT DF_staff_created DEFAULT SYSUTCDATETIME(),
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_staff_updated DEFAULT SYSUTCDATETIME(),
      email_normalized AS LOWER(email) PERSISTED,
      CHECK ((activation_pin_hash IS NULL AND activation_expires_at IS NULL) OR (activation_pin_hash IS NOT NULL AND activation_expires_at IS NOT NULL)),
      CHECK ((reset_pin_hash IS NULL AND reset_expires_at IS NULL) OR (reset_pin_hash IS NOT NULL AND reset_expires_at IS NOT NULL))
    );
  END;

  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.staff_admins') AND name = N'staff_admins_email_unique_idx')
    CREATE UNIQUE INDEX staff_admins_email_unique_idx ON dbo.staff_admins(email_normalized) WHERE email IS NOT NULL AND active = 1;
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.staff_admins') AND name = N'staff_admins_login_pin_hash_idx')
    CREATE UNIQUE INDEX staff_admins_login_pin_hash_idx ON dbo.staff_admins(login_pin_hash) WHERE login_pin_hash IS NOT NULL;

  IF OBJECT_ID(N'dbo.orders', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.orders (
      id uniqueidentifier NOT NULL CONSTRAINT PK_orders PRIMARY KEY,
      order_number varchar(20) NOT NULL CONSTRAINT UQ_orders_number UNIQUE,
      items nvarchar(max) NOT NULL CHECK (ISJSON(items) = 1),
      delivery_address nvarchar(max) NOT NULL CHECK (ISJSON(delivery_address) = 1),
      currency char(3) NOT NULL CONSTRAINT DF_orders_currency DEFAULT 'ZAR' CHECK (currency = 'ZAR'),
      subtotal_cents int NOT NULL CHECK (subtotal_cents > 0),
      shipping_cents int NOT NULL CHECK (shipping_cents >= 0),
      total_cents int NOT NULL,
      status varchar(20) NOT NULL CONSTRAINT DF_orders_status DEFAULT 'pending' CHECK (status IN ('pending', 'paid', 'cancelled', 'failed', 'returned')),
      fulfillment_status varchar(30) NOT NULL CONSTRAINT DF_orders_fulfillment DEFAULT 'awaiting_fulfillment' CHECK (fulfillment_status IN ('awaiting_fulfillment', 'processing', 'shipped', 'delivered', 'inventory_review')),
      tracking_reference varchar(100),
      ozow_transaction_id varchar(50) CONSTRAINT UQ_orders_ozow_transaction UNIQUE,
      ozow_status_message varchar(150),
      payment_attempts int NOT NULL CONSTRAINT DF_orders_payment_attempts DEFAULT 0 CHECK (payment_attempts >= 0),
      payment_session_started_at datetime2(3),
      inventory_reserved bit NOT NULL CONSTRAINT DF_orders_inventory_reserved DEFAULT 0,
      terms_accepted bit NOT NULL CONSTRAINT DF_orders_terms_accepted DEFAULT 0,
      terms_version varchar(20),
      terms_accepted_at datetime2(3),
      idempotency_key uniqueidentifier CONSTRAINT UQ_orders_idempotency UNIQUE,
      request_fingerprint char(64),
      created_at datetime2(3) NOT NULL CONSTRAINT DF_orders_created DEFAULT SYSUTCDATETIME(),
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_orders_updated DEFAULT SYSUTCDATETIME(),
      CHECK (total_cents = subtotal_cents + shipping_cents),
      CHECK (terms_accepted = 0 OR (terms_version IS NOT NULL AND terms_accepted_at IS NOT NULL))
    );
  END;

  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.orders') AND name = N'orders_created_at_idx')
    CREATE INDEX orders_created_at_idx ON dbo.orders(created_at DESC);
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.orders') AND name = N'orders_status_created_at_idx')
    CREATE INDEX orders_status_created_at_idx ON dbo.orders(status, created_at DESC);
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.orders') AND name = N'orders_fulfillment_created_at_idx')
    CREATE INDEX orders_fulfillment_created_at_idx ON dbo.orders(fulfillment_status, created_at DESC);

  IF OBJECT_ID(N'dbo.admin_signups', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.admin_signups (
      id uniqueidentifier NOT NULL CONSTRAINT PK_admin_signups PRIMARY KEY,
      display_name varchar(80) NOT NULL,
      email varchar(254) NOT NULL,
      cell_number varchar(30) NOT NULL,
      age smallint NOT NULL CHECK (age BETWEEN 18 AND 120),
      requested_role varchar(40) NOT NULL CHECK (requested_role IN ('website_management', 'delivery_management', 'staff_management')),
      id_number_ciphertext nvarchar(max),
      id_number_iv varchar(32),
      id_number_tag varchar(32),
      status varchar(20) NOT NULL CONSTRAINT DF_admin_signups_status DEFAULT 'pending_email' CHECK (status IN ('pending_email', 'pending_review', 'approved', 'rejected')),
      email_verified_at datetime2(3),
      email_verification_hash char(64),
      verification_expires_at datetime2(3),
      verification_sent_at datetime2(3) NOT NULL CONSTRAINT DF_admin_signups_verification_sent DEFAULT SYSUTCDATETIME(),
      verification_attempts smallint NOT NULL CONSTRAINT DF_admin_signups_attempts DEFAULT 0 CHECK (verification_attempts BETWEEN 0 AND 5),
      approved_role varchar(40) CHECK (approved_role IS NULL OR approved_role IN ('website_management', 'delivery_management', 'staff_management', 'top_management')),
      approved_admin_id varchar(40) REFERENCES dbo.staff_admins(admin_id),
      credentials_sent_at datetime2(3),
      reviewed_by varchar(40) REFERENCES dbo.staff_admins(admin_id),
      reviewed_at datetime2(3),
      created_at datetime2(3) NOT NULL CONSTRAINT DF_admin_signups_created DEFAULT SYSUTCDATETIME(),
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_admin_signups_updated DEFAULT SYSUTCDATETIME(),
      pending_email AS (CASE WHEN status IN ('pending_email', 'pending_review') THEN LOWER(email) END) PERSISTED
    );
  END;

  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.admin_signups') AND name = N'admin_signups_pending_email_idx')
    CREATE UNIQUE INDEX admin_signups_pending_email_idx ON dbo.admin_signups(pending_email) WHERE status >= 'pending_email' AND status <= 'pending_review';

  IF OBJECT_ID(N'dbo.admin_sessions', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.admin_sessions (
      token_hash char(64) NOT NULL CONSTRAINT PK_admin_sessions PRIMARY KEY,
      email varchar(254),
      admin_id varchar(40) REFERENCES dbo.staff_admins(admin_id) ON DELETE CASCADE,
      expires_at datetime2(3) NOT NULL,
      created_at datetime2(3) NOT NULL CONSTRAINT DF_admin_sessions_created DEFAULT SYSUTCDATETIME()
    );
  END;
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.admin_sessions') AND name = N'admin_sessions_expires_at_idx')
    CREATE INDEX admin_sessions_expires_at_idx ON dbo.admin_sessions(expires_at);
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.admin_sessions') AND name = N'admin_sessions_admin_id_idx')
    CREATE INDEX admin_sessions_admin_id_idx ON dbo.admin_sessions(admin_id);

  IF OBJECT_ID(N'dbo.admin_login_challenges', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.admin_login_challenges (
      token_hash char(64) NOT NULL CONSTRAINT PK_admin_login_challenges PRIMARY KEY,
      admin_id varchar(40) NOT NULL REFERENCES dbo.staff_admins(admin_id) ON DELETE CASCADE,
      expires_at datetime2(3) NOT NULL,
      created_at datetime2(3) NOT NULL CONSTRAINT DF_login_challenges_created DEFAULT SYSUTCDATETIME()
    );
  END;
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.admin_login_challenges') AND name = N'admin_login_challenges_expires_at_idx')
    CREATE INDEX admin_login_challenges_expires_at_idx ON dbo.admin_login_challenges(expires_at);
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.admin_login_challenges') AND name = N'admin_login_challenges_admin_id_idx')
    CREATE INDEX admin_login_challenges_admin_id_idx ON dbo.admin_login_challenges(admin_id);

  IF OBJECT_ID(N'dbo.admin_delivery_settings', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.admin_delivery_settings (
      id smallint NOT NULL CONSTRAINT PK_admin_delivery_settings PRIMARY KEY CONSTRAINT DF_delivery_settings_id DEFAULT 1 CHECK (id = 1),
      recipient_name varchar(100) NOT NULL,
      email nvarchar(max) NOT NULL,
      phone varchar(30) NOT NULL,
      address varchar(150) NOT NULL,
      address2 varchar(100) NOT NULL CONSTRAINT DF_delivery_address2 DEFAULT '',
      city varchar(100) NOT NULL,
      province varchar(50) NOT NULL,
      postal_code varchar(16) NOT NULL,
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_delivery_updated DEFAULT SYSUTCDATETIME()
    );
  END;

  IF OBJECT_ID(N'dbo.admin_ozow_settings', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.admin_ozow_settings (
      id smallint NOT NULL CONSTRAINT PK_admin_ozow_settings PRIMARY KEY CONSTRAINT DF_ozow_settings_id DEFAULT 1 CHECK (id = 1),
      site_code varchar(100) NOT NULL,
      private_key_ciphertext nvarchar(max) NOT NULL,
      api_key_ciphertext nvarchar(max) NOT NULL,
      is_test bit NOT NULL CONSTRAINT DF_ozow_settings_test DEFAULT 1,
      api_base_url varchar(255) NOT NULL CONSTRAINT DF_ozow_settings_url DEFAULT 'https://api.ozow.com',
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_ozow_updated DEFAULT SYSUTCDATETIME()
    );
  END;

  IF OBJECT_ID(N'dbo.admin_smtp_settings', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.admin_smtp_settings (
      id smallint NOT NULL CONSTRAINT PK_admin_smtp_settings PRIMARY KEY CONSTRAINT DF_smtp_settings_id DEFAULT 1 CHECK (id = 1),
      host varchar(255) NOT NULL,
      port int NOT NULL CHECK (port BETWEEN 1 AND 65535),
      secure bit NOT NULL CONSTRAINT DF_smtp_secure DEFAULT 0,
      auth_enabled bit NOT NULL CONSTRAINT DF_smtp_auth_enabled DEFAULT 1,
      username varchar(254) NOT NULL CONSTRAINT DF_smtp_username DEFAULT '',
      password_ciphertext nvarchar(max) NOT NULL,
      sender varchar(254) NOT NULL,
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_smtp_updated DEFAULT SYSUTCDATETIME()
    );
  END;

  IF OBJECT_ID(N'dbo.site_settings', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.site_settings (
      id smallint NOT NULL CONSTRAINT PK_site_settings PRIMARY KEY CONSTRAINT DF_site_settings_id DEFAULT 1 CHECK (id = 1),
      store_open bit NOT NULL CONSTRAINT DF_site_store_open DEFAULT 1,
      announcement_text varchar(240) NOT NULL CONSTRAINT DF_site_announcement DEFAULT 'Thoughtful goods, delivered across South Africa',
      shipping_fee_cents int NOT NULL CONSTRAINT DF_site_shipping_fee DEFAULT 6000 CHECK (shipping_fee_cents BETWEEN 0 AND 999999999),
      free_shipping_threshold_cents int NOT NULL CONSTRAINT DF_site_free_shipping DEFAULT 75000 CHECK (free_shipping_threshold_cents BETWEEN 0 AND 999999999),
      advert_enabled bit NOT NULL CONSTRAINT DF_site_advert_enabled DEFAULT 0,
      advert_media_type varchar(10) NOT NULL CONSTRAINT DF_site_media_type DEFAULT '',
      advert_media nvarchar(max) NOT NULL CONSTRAINT DF_site_media DEFAULT '',
      advert_media_items nvarchar(max) NOT NULL CONSTRAINT DF_site_media_items DEFAULT N'[]',
      advert_alt_text varchar(160) NOT NULL CONSTRAINT DF_site_alt_text DEFAULT '',
      advert_headline varchar(120) NOT NULL CONSTRAINT DF_site_headline DEFAULT '',
      advert_message varchar(300) NOT NULL CONSTRAINT DF_site_message DEFAULT '',
      advert_button_text varchar(40) NOT NULL CONSTRAINT DF_site_button_text DEFAULT '',
      advert_button_url varchar(500) NOT NULL CONSTRAINT DF_site_button_url DEFAULT '',
      updated_at datetime2(3) NOT NULL CONSTRAINT DF_site_updated DEFAULT SYSUTCDATETIME(),
      CHECK (ISJSON(advert_media_items) = 1 AND LEFT(LTRIM(advert_media_items), 1) = N'[')
    );
  END;

  IF NOT EXISTS (SELECT 1 FROM dbo.site_settings WHERE id = 1)
    INSERT INTO dbo.site_settings(id) VALUES (1);

  IF OBJECT_ID(N'dbo.admin_audit_log', N'U') IS NULL
  BEGIN
    CREATE TABLE dbo.admin_audit_log (
      id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_admin_audit_log PRIMARY KEY,
      admin_email varchar(254),
      admin_id varchar(40),
      action varchar(50) NOT NULL,
      entity_type varchar(30) NOT NULL,
      entity_id varchar(80) NOT NULL,
      details nvarchar(max) NOT NULL CONSTRAINT DF_audit_details DEFAULT N'{}' CHECK (ISJSON(details) = 1),
      created_at datetime2(3) NOT NULL CONSTRAINT DF_audit_created DEFAULT SYSUTCDATETIME()
    );
  END;
  IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.admin_audit_log') AND name = N'admin_audit_log_created_at_idx')
    CREATE INDEX admin_audit_log_created_at_idx ON dbo.admin_audit_log(created_at DESC);

  COMMIT TRANSACTION;
END TRY
BEGIN CATCH
  IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
  THROW;
END CATCH;
