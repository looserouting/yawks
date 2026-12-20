import { DataTypes } from 'sequelize';

const defineKeys = (sequelize) => {
    const Keys = sequelize.define('Keys', {
        id: {
            type: DataTypes.INTEGER,
            primaryKey: true,
            autoIncrement: true
        },
        email: {
            type: DataTypes.STRING,
            allowNull: false
        },
        wkdHash: {
            type: DataTypes.STRING,
            allowNull: false
        },
        domain: {
            type: DataTypes.STRING,
            allowNull: false
        },
        publickey: {
            type: DataTypes.TEXT,
            allowNull: false
        },
        encrypted_revocation_certificate: {
            type: DataTypes.TEXT,
            allowNull: true
        },
        submission_key_fingerprint: {
            type: DataTypes.STRING,
            allowNull: true
        },
        status: {
            type: DataTypes.ENUM('pending', 'published', 'revoked'),
            allowNull: false,
            defaultValue: 'pending'
        },
        fingerprint: {
            type: DataTypes.STRING,
            allowNull: false
        },
        user_ids: {
            type: DataTypes.TEXT,
            allowNull: true
        },
        keycreationtime: {
            type: DataTypes.DATE,
            allowNull: false
        },
        key_expires_at: {
            type: DataTypes.DATE,
            allowNull: true
        },
        activation_date: {
            type: DataTypes.DATE,
            allowNull: true
        },
        revoked_at: {
            type: DataTypes.DATE,
            allowNull: true
        }
    }, {
        indexes: [
            {
                unique: true,
                fields: ['domain', 'wkdHash']
            }
        ]
    });

    const Request = sequelize.define('Request', {
        id: {
            type: DataTypes.INTEGER,
            primaryKey: true,
            autoIncrement: true
        },
        token: {
            type: DataTypes.STRING(64),
            allowNull: false,
            unique: true
        },
        email: {
            type: DataTypes.STRING,
            allowNull: false
        },
        domain: {
            type: DataTypes.STRING,
            allowNull: false
        },
        wkdHash: {
            type: DataTypes.STRING,
            allowNull: false
        },
        publickey: {
            type: DataTypes.TEXT,
            allowNull: false
        },
        encrypted_revocation_certificate: {
            type: DataTypes.TEXT,
            allowNull: true
        },
        submission_key_fingerprint: {
            type: DataTypes.STRING,
            allowNull: true
        },
        fingerprint: {
            type: DataTypes.STRING,
            allowNull: false
        },
        keycreationtime: {
            type: DataTypes.DATE,
            allowNull: false
        },
        status: {
            type: DataTypes.ENUM('pending', 'approved', 'rejected', 'revoked', 'expired'),
            defaultValue: 'pending',
            allowNull: false
        },
        expires_at: {
            type: DataTypes.DATE,
            allowNull: false
        },
        processed_at: {
            type: DataTypes.DATE,
            allowNull: true
        }
    });

    // Permanent tombstones: revoked fingerprints must never be republished,
    // even after a replacement key overwrote the address's Keys row.
    const RevokedKeys = sequelize.define('RevokedKeys', {
        id: {
            type: DataTypes.INTEGER,
            primaryKey: true,
            autoIncrement: true
        },
        fingerprint: {
            type: DataTypes.STRING,
            allowNull: false
        },
        email: {
            type: DataTypes.STRING,
            allowNull: false
        },
        domain: {
            type: DataTypes.STRING,
            allowNull: false
        },
        revoked_at: {
            type: DataTypes.DATE,
            allowNull: false
        }
    }, {
        indexes: [
            {
                unique: true,
                fields: ['fingerprint']
            }
        ]
    });

    // Short-lived, single-use tokens for email-confirmed self-revocation.
    // Only the SHA-256 hash of the token is stored.
    const RevocationRequests = sequelize.define('RevocationRequest', {
        id: {
            type: DataTypes.INTEGER,
            primaryKey: true,
            autoIncrement: true
        },
        token_hash: {
            type: DataTypes.STRING(64),
            allowNull: false,
            unique: true
        },
        email: {
            type: DataTypes.STRING,
            allowNull: false
        },
        domain: {
            type: DataTypes.STRING,
            allowNull: false
        },
        fingerprint: {
            type: DataTypes.STRING,
            allowNull: false
        },
        status: {
            type: DataTypes.ENUM('pending', 'used', 'expired'),
            allowNull: false,
            defaultValue: 'pending'
        },
        expires_at: {
            type: DataTypes.DATE,
            allowNull: false
        },
        processed_at: {
            type: DataTypes.DATE,
            allowNull: true
        }
    });

    const AuditEvent = sequelize.define('AuditEvent', {
        id: {
            type: DataTypes.INTEGER,
            primaryKey: true,
            autoIncrement: true
        },
        action: {
            type: DataTypes.STRING(64),
            allowNull: false
        },
        email: {
            type: DataTypes.STRING,
            allowNull: true
        },
        fingerprint: {
            type: DataTypes.STRING,
            allowNull: true
        },
        domain: {
            type: DataTypes.STRING,
            allowNull: true
        },
        actor: {
            type: DataTypes.STRING(32),
            allowNull: true
        },
        ip: {
            type: DataTypes.STRING(64),
            allowNull: true
        },
        details: {
            type: DataTypes.TEXT,
            allowNull: true
        }
    });

    return { Keys, Request, RevokedKeys, RevocationRequests, AuditEvent };
};

export default defineKeys;
