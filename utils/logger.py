import logging
import sys

def setup_logger(name="crypto_vault"):
    """
    Sets up a secure logger.
    
    Configures logging to standard output.
    Level: INFO by default.
    """
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
    return logger

def secure_log_error(logger, message: str, exc: Exception):
    """
    Logs an error without exposing full traceback details that might leak memory contents in some distinct cases,
    though standard python tracebacks are usually okay.
    Detailed tracebacks are helpful for debugging, but in a high-security context, we might want to be careful.
    For this 'Resume Project', a standard log is fine, but we prefix it to show intent.
    """
    logger.error(f"[SECURE FAIL] {message}: {str(exc)}")
