import { Sequelize, QueryTypes, DataTypes } from 'sequelize';
import config from '../config.js';
import { validateConfig } from '../service/configValidation.js';
import defineKeys from './keys.js';
import process from 'process';

validateConfig(config);

// Initialize Sequelize
export const sequelize = new Sequelize(config.database_uri, { logging: false });

// Initialize models
export const { Keys, Request, RevokedKeys, RevocationRequests, AuditEvent } = defineKeys(sequelize);

async function tableNames(queryInterface) {
  const tables = await queryInterface.showAllTables();
  return tables.map(table => typeof table === 'string' ? table : (table.tableName || table.name));
}

async function countRows(tableName) {
  const rows = await sequelize.query(`SELECT COUNT(*) AS count FROM "${tableName}"`, { type: QueryTypes.SELECT });
  return Number(rows[0]?.count ?? 0);
}

// The pre-0.2 schema used a composite primary key on Keys and a different
// Requests layout. Since this is pre-release, recreate empty legacy tables.
async function handleLegacySchema() {
  const queryInterface = sequelize.getQueryInterface();
  const names = await tableNames(queryInterface);

  const legacyKeys = names.includes('Keys') && !(await queryInterface.describeTable('Keys')).id;
  const legacyRequests = names.includes('Requests') && !(await queryInterface.describeTable('Requests')).domain;

  if (!legacyKeys && !legacyRequests) return;

  const legacyTables = [];
  if (legacyKeys) legacyTables.push('Keys');
  if (legacyRequests) legacyTables.push('Requests');

  for (const table of legacyTables) {
    if (await countRows(table) > 0) {
      throw new Error(`Legacy database schema detected in table "${table}" with existing rows. Please migrate or remove the pre-release database before starting.`);
    }
  }

  for (const table of legacyTables) {
    await queryInterface.dropTable(table);
    console.log(`Dropped empty legacy table: ${table}`);
  }
}

// sequelize.sync({ force: false }) does not add columns to existing tables.
// Add new columns explicitly so upgrades keep working without a migration tool.
async function addMissingColumns() {
  const queryInterface = sequelize.getQueryInterface();
  const additions = {
    Keys: {
      encrypted_revocation_certificate: { type: DataTypes.TEXT, allowNull: true },
      submission_key_fingerprint: { type: DataTypes.STRING, allowNull: true },
      revoked_at: { type: DataTypes.DATE, allowNull: true },
      user_ids: { type: DataTypes.TEXT, allowNull: true },
      key_expires_at: { type: DataTypes.DATE, allowNull: true }
    },
    Requests: {
      encrypted_revocation_certificate: { type: DataTypes.TEXT, allowNull: true },
      submission_key_fingerprint: { type: DataTypes.STRING, allowNull: true }
    }
  };

  for (const [table, columns] of Object.entries(additions)) {
    const description = await queryInterface.describeTable(table);
    for (const [column, definition] of Object.entries(columns)) {
      if (!description[column]) {
        await queryInterface.addColumn(table, column, definition);
        console.log(`Added column ${table}.${column}`);
      }
    }
  }
}

// Backfill permanent tombstones for keys revoked before the RevokedKeys table existed.
async function backfillRevokedKeys() {
  const revoked = await Keys.findAll({
    where: { status: 'revoked' },
    attributes: ['fingerprint', 'email', 'domain', 'revoked_at']
  });

  for (const key of revoked) {
    if (!key.fingerprint) continue;
    const [, created] = await RevokedKeys.findOrCreate({
      where: { fingerprint: key.fingerprint.toLowerCase() },
      defaults: {
        email: key.email,
        domain: key.domain,
        revoked_at: key.revoked_at || new Date()
      }
    });
    if (created) {
      console.log(`Backfilled revoked key tombstone for ${key.fingerprint}`);
    }
  }
}

// Function to initialize the database
async function initializeDatabase() {
  try {
    // Authenticate and sync models with the database
    await sequelize.authenticate();
    console.log('Connection established successfully.');

    await handleLegacySchema();
    await sequelize.sync({ force: false });
    await addMissingColumns();
    await backfillRevokedKeys();
    console.log('Tables created or synchronized successfully.');
  } catch (err) {
    console.error('Error initializing the database:', err.message);
    process.exit(1);
  }
}

await initializeDatabase();

// Export sequelize
export default sequelize;
