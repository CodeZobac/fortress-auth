#!/usr/bin/env python3

"""
Production Backup System for Goalkeeper Authentication Service

This script provides comprehensive backup and recovery capabilities with
encryption, verification, and automated retention management.
"""

import asyncio
import json
import logging
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, List, Optional
import hashlib
import aiohttp

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    handlers=[
        logging.FileHandler('/var/log/email-service/backup.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class ProductionBackupSystem:
    """Comprehensive production backup system"""
    
    def __init__(self):
        self.app_dir = "/opt/email-service"
        self.backup_base = "/opt/email-service-backups"
        self.config_dir = "/etc/email-service"
        self.log_dir = "/var/log/email-service"
        self.service_name = "email-service"
        self.app_url = "http://localhost:8000"
        
        # Backup configuration
        self.retention_policies = {
            'daily': 7,      # Keep 7 daily backups
            'weekly': 4,     # Keep 4 weekly backups
            'monthly': 12,   # Keep 12 monthly backups
            'emergency': 30  # Keep emergency backups for 30 days
        }
        
        # Encryption settings
        self.encryption_key_file = os.path.join(self.config_dir, "backup.key")
        self.use_encryption = os.path.exists(self.encryption_key_file)
        
        # Ensure backup directories exist
        for backup_type in self.retention_policies.keys():
            os.makedirs(os.path.join(self.backup_base, backup_type), exist_ok=True)
    
    def generate_backup_id(self) -> str:
        """Generate unique backup ID"""
        return datetime.now().strftime("%Y%m%d_%H%M%S")
    
    def create_encrypted_archive(self, source_dir: str, output_file: str) -> bool:
        """Create encrypted tar archive"""
        try:
            if self.use_encryption:
                # Create tar archive and encrypt it
                cmd = [
                    'tar', '-czf', '-', '-C', source_dir, '.',
                    '|', 'openssl', 'enc', '-aes-256-cbc', '-salt',
                    '-pass', f'file:{self.encryption_key_file}',
                    '-out', output_file
                ]
                
                # Use shell to handle pipe
                result = subprocess.run(
                    ' '.join(cmd),
                    shell=True,
                    capture_output=True,
                    text=True
                )
                
                if result.returncode != 0:
                    logger.error(f"Encryption failed: {result.stderr}")
                    return False
                    
                logger.info(f"Created encrypted archive: {output_file}")
            else:
                # Create regular tar archive
                with tarfile.open(output_file, 'w:gz') as tar:
                    tar.add(source_dir, arcname='.')
                logger.info(f"Created archive: {output_file}")
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to create archive: {e}")
            return False
    
    def verify_archive(self, archive_file: str) -> bool:
        """Verify archive integrity"""
        try:
            if self.use_encryption and archive_file.endswith('.enc'):
                # Verify encrypted archive
                cmd = [
                    'openssl', 'enc', '-aes-256-cbc', '-d', '-salt',
                    '-pass', f'file:{self.encryption_key_file}',
                    '-in', archive_file,
                    '|', 'tar', '-tzf', '-'
                ]
                
                result = subprocess.run(
                    ' '.join(cmd),
                    shell=True,
                    capture_output=True,
                    text=True,
                    stdout=subprocess.DEVNULL
                )
                
                return result.returncode == 0
            else:
                # Verify regular archive
                with tarfile.open(archive_file, 'r:gz') as tar:
                    # Try to list contents
                    tar.getnames()
                return True
                
        except Exception as e:
            logger.error(f"Archive verification failed: {e}")
            return False
    
    def calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA256 hash of file"""
        try:
            hash_sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_sha256.update(chunk)
            return hash_sha256.hexdigest()
        except Exception as e:
            logger.error(f"Failed to calculate hash: {e}")
            return ""
    
    def backup_application(self, backup_dir: str, backup_id: str) -> Dict[str, Any]:
        """Backup application directory"""
        logger.info("Backing up application directory")
        
        backup_info = {
            'component': 'application',
            'source': self.app_dir,
            'success': False,
            'file_path': '',
            'file_size': 0,
            'file_hash': '',
            'verification': False
        }
        
        try:
            # Create temporary directory for staging
            with tempfile.TemporaryDirectory() as temp_dir:
                staging_dir = os.path.join(temp_dir, 'app')
                shutil.copytree(self.app_dir, staging_dir, 
                              ignore=shutil.ignore_patterns('*.pyc', '__pycache__', '.git', '.venv'))
                
                # Create archive
                archive_name = f"app-{backup_id}.tar.gz"
                if self.use_encryption:
                    archive_name += ".enc"
                
                archive_path = os.path.join(backup_dir, archive_name)
                
                if self.create_encrypted_archive(staging_dir, archive_path):
                    # Verify archive
                    if self.verify_archive(archive_path):
                        backup_info.update({
                            'success': True,
                            'file_path': archive_path,
                            'file_size': os.path.getsize(archive_path),
                            'file_hash': self.calculate_file_hash(archive_path),
                            'verification': True
                        })
                        logger.info(f"Application backup completed: {archive_name}")
                    else:
                        logger.error("Application backup verification failed")
                        if os.path.exists(archive_path):
                            os.remove(archive_path)
                
        except Exception as e:
            logger.error(f"Application backup failed: {e}")
            backup_info['error'] = str(e)
        
        return backup_info
    
    def backup_configuration(self, backup_dir: str, backup_id: str) -> Dict[str, Any]:
        """Backup configuration files"""
        logger.info("Backing up configuration")
        
        backup_info = {
            'component': 'configuration',
            'success': False,
            'file_path': '',
            'file_size': 0,
            'file_hash': '',
            'verification': False
        }
        
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                config_staging = os.path.join(temp_dir, 'config')
                os.makedirs(config_staging)
                
                # Copy configuration files
                config_files = [
                    '/etc/email-service/.env',
                    '/etc/systemd/system/email-service.service',
                    '/etc/nginx/sites-available/email-service'
                ]
                
                for config_file in config_files:
                    if os.path.exists(config_file):
                        dest_name = os.path.basename(config_file)
                        if config_file.endswith('.env'):
                            dest_name = 'environment'
                        elif 'systemd' in config_file:
                            dest_name = 'systemd-service'
                        elif 'nginx' in config_file:
                            dest_name = 'nginx-config'
                        
                        shutil.copy2(config_file, os.path.join(config_staging, dest_name))
                
                # Copy entire config directory if it exists
                if os.path.exists(self.config_dir):
                    shutil.copytree(self.config_dir, 
                                  os.path.join(config_staging, 'email-service-config'),
                                  dirs_exist_ok=True)
                
                # Create archive
                archive_name = f"config-{backup_id}.tar.gz"
                if self.use_encryption:
                    archive_name += ".enc"
                
                archive_path = os.path.join(backup_dir, archive_name)
                
                if self.create_encrypted_archive(config_staging, archive_path):
                    if self.verify_archive(archive_path):
                        backup_info.update({
                            'success': True,
                            'file_path': archive_path,
                            'file_size': os.path.getsize(archive_path),
                            'file_hash': self.calculate_file_hash(archive_path),
                            'verification': True
                        })
                        logger.info(f"Configuration backup completed: {archive_name}")
                    else:
                        logger.error("Configuration backup verification failed")
                        if os.path.exists(archive_path):
                            os.remove(archive_path)
                
        except Exception as e:
            logger.error(f"Configuration backup failed: {e}")
            backup_info['error'] = str(e)
        
        return backup_info
    
    def backup_logs(self, backup_dir: str, backup_id: str, days: int = 7) -> Dict[str, Any]:
        """Backup recent log files"""
        logger.info(f"Backing up logs from last {days} days")
        
        backup_info = {
            'component': 'logs',
            'success': False,
            'file_path': '',
            'file_size': 0,
            'file_hash': '',
            'verification': False
        }
        
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                logs_staging = os.path.join(temp_dir, 'logs')
                os.makedirs(logs_staging)
                
                # Find recent log files
                cutoff_date = datetime.now() - timedelta(days=days)
                log_files_copied = 0
                
                if os.path.exists(self.log_dir):
                    for log_file in os.listdir(self.log_dir):
                        log_path = os.path.join(self.log_dir, log_file)
                        if os.path.isfile(log_path):
                            # Check file modification time
                            mtime = datetime.fromtimestamp(os.path.getmtime(log_path))
                            if mtime >= cutoff_date:
                                shutil.copy2(log_path, logs_staging)
                                log_files_copied += 1
                
                if log_files_copied > 0:
                    # Create archive
                    archive_name = f"logs-{backup_id}.tar.gz"
                    if self.use_encryption:
                        archive_name += ".enc"
                    
                    archive_path = os.path.join(backup_dir, archive_name)
                    
                    if self.create_encrypted_archive(logs_staging, archive_path):
                        if self.verify_archive(archive_path):
                            backup_info.update({
                                'success': True,
                                'file_path': archive_path,
                                'file_size': os.path.getsize(archive_path),
                                'file_hash': self.calculate_file_hash(archive_path),
                                'verification': True,
                                'files_count': log_files_copied
                            })
                            logger.info(f"Logs backup completed: {archive_name} ({log_files_copied} files)")
                        else:
                            logger.error("Logs backup verification failed")
                            if os.path.exists(archive_path):
                                os.remove(archive_path)
                else:
                    logger.info("No recent log files to backup")
                    backup_info['success'] = True
                    backup_info['files_count'] = 0
                
        except Exception as e:
            logger.error(f"Logs backup failed: {e}")
            backup_info['error'] = str(e)
        
        return backup_info
    
    async def notify_backup_completion(self, backup_result: Dict[str, Any]):
        """Notify application of backup completion"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.app_url}/api/v1/security/events",
                    json={
                        'event_type': 'backup_completed',
                        'severity': 'info' if backup_result['success'] else 'warning',
                        'details': backup_result
                    },
                    headers={'Content-Type': 'application/json'}
                ) as response:
                    if response.status != 200:
                        logger.warning(f"Failed to notify application: HTTP {response.status}")
        except Exception as e:
            logger.warning(f"Failed to notify application: {e}")
    
    def cleanup_old_backups(self, backup_type: str):
        """Clean up old backups based on retention policy"""
        try:
            backup_dir = os.path.join(self.backup_base, backup_type)
            retention_days = self.retention_policies.get(backup_type, 7)
            
            cutoff_date = datetime.now() - timedelta(days=retention_days)
            
            deleted_count = 0
            for item in os.listdir(backup_dir):
                item_path = os.path.join(backup_dir, item)
                if os.path.isfile(item_path):
                    mtime = datetime.fromtimestamp(os.path.getmtime(item_path))
                    if mtime < cutoff_date:
                        os.remove(item_path)
                        deleted_count += 1
                        logger.info(f"Deleted old backup: {item}")
            
            if deleted_count > 0:
                logger.info(f"Cleaned up {deleted_count} old {backup_type} backups")
                
        except Exception as e:
            logger.error(f"Failed to cleanup old backups: {e}")
    
    async def create_backup(self, backup_type: str = 'daily') -> Dict[str, Any]:
        """Create comprehensive backup"""
        logger.info(f"Starting {backup_type} backup")
        
        backup_id = self.generate_backup_id()
        backup_dir = os.path.join(self.backup_base, backup_type)
        
        backup_result = {
            'backup_type': backup_type,
            'backup_id': backup_id,
            'timestamp': datetime.now().isoformat(),
            'success': False,
            'components': {},
            'total_size': 0,
            'encrypted': self.use_encryption
        }
        
        try:
            # Backup application
            app_backup = self.backup_application(backup_dir, backup_id)
            backup_result['components']['application'] = app_backup
            
            # Backup configuration
            config_backup = self.backup_configuration(backup_dir, backup_id)
            backup_result['components']['configuration'] = config_backup
            
            # Backup logs
            logs_backup = self.backup_logs(backup_dir, backup_id)
            backup_result['components']['logs'] = logs_backup
            
            # Calculate total size
            total_size = sum(
                comp.get('file_size', 0) 
                for comp in backup_result['components'].values()
            )
            backup_result['total_size'] = total_size
            
            # Check overall success
            all_successful = all(
                comp.get('success', False) 
                for comp in backup_result['components'].values()
            )
            backup_result['success'] = all_successful
            
            # Create manifest file
            manifest_file = os.path.join(backup_dir, f"manifest-{backup_id}.json")
            with open(manifest_file, 'w') as f:
                json.dump(backup_result, f, indent=2)
            
            # Cleanup old backups
            self.cleanup_old_backups(backup_type)
            
            # Notify application
            await self.notify_backup_completion(backup_result)
            
            if all_successful:
                logger.info(f"Backup completed successfully - Size: {total_size / (1024*1024):.1f} MB")
            else:
                logger.warning("Backup completed with some failures")
                
        except Exception as e:
            logger.error(f"Backup failed: {e}")
            backup_result['error'] = str(e)
        
        return backup_result
    
    def list_backups(self, backup_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """List available backups"""
        backups = []
        
        backup_types = [backup_type] if backup_type else self.retention_policies.keys()
        
        for btype in backup_types:
            backup_dir = os.path.join(self.backup_base, btype)
            if not os.path.exists(backup_dir):
                continue
                
            for item in os.listdir(backup_dir):
                if item.startswith('manifest-') and item.endswith('.json'):
                    manifest_path = os.path.join(backup_dir, item)
                    try:
                        with open(manifest_path, 'r') as f:
                            backup_info = json.load(f)
                            backup_info['manifest_file'] = manifest_path
                            backups.append(backup_info)
                    except Exception as e:
                        logger.error(f"Failed to read manifest {item}: {e}")
        
        # Sort by timestamp (newest first)
        backups.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        return backups

async def main():
    """Main function"""
    if len(sys.argv) < 2:
        print("Usage: python3 production_backup_system.py <command> [options]")
        print("Commands:")
        print("  backup [daily|weekly|monthly|emergency] - Create backup")
        print("  list [backup_type] - List available backups")
        print("  cleanup [backup_type] - Clean up old backups")
        sys.exit(1)
    
    command = sys.argv[1]
    backup_system = ProductionBackupSystem()
    
    try:
        if command == 'backup':
            backup_type = sys.argv[2] if len(sys.argv) > 2 else 'daily'
            result = await backup_system.create_backup(backup_type)
            
            print(f"Backup Result: {'SUCCESS' if result['success'] else 'FAILED'}")
            print(f"Backup ID: {result['backup_id']}")
            print(f"Total Size: {result['total_size'] / (1024*1024):.1f} MB")
            
            for component, info in result['components'].items():
                status = 'OK' if info['success'] else 'FAILED'
                print(f"  {component}: {status}")
            
            sys.exit(0 if result['success'] else 1)
            
        elif command == 'list':
            backup_type = sys.argv[2] if len(sys.argv) > 2 else None
            backups = backup_system.list_backups(backup_type)
            
            print(f"Available Backups ({len(backups)}):")
            for backup in backups[:10]:  # Show last 10
                status = 'OK' if backup['success'] else 'FAILED'
                size_mb = backup['total_size'] / (1024*1024)
                print(f"  {backup['backup_id']} ({backup['backup_type']}) - {status} - {size_mb:.1f} MB")
            
        elif command == 'cleanup':
            backup_type = sys.argv[2] if len(sys.argv) > 2 else None
            if backup_type:
                backup_system.cleanup_old_backups(backup_type)
            else:
                for btype in backup_system.retention_policies.keys():
                    backup_system.cleanup_old_backups(btype)
            print("Cleanup completed")
            
        else:
            print(f"Unknown command: {command}")
            sys.exit(1)
            
    except Exception as e:
        logger.error(f"Command failed: {e}")
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(main())