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
        status: {
            type: DataTypes.ENUM('pending', 'published', 'revoked'),
            allowNull: false,
            defaultValue: 'pending'
        },
        fingerprint: {
            type: DataTypes.STRING,
            allowNull: false
        },
        keycreationtime: {
            type: DataTypes.DATE,
            allowNull: false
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

    return { Keys, Request };
};

export default defineKeys;
