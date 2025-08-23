#!/bin/bash

# SignatureHawk Optimized Build Script
# This script demonstrates various Docker build optimization strategies

set -e

echo "🚀 SignatureHawk Optimized Build Script"
echo "========================================"

# Function to show build time
show_build_time() {
    local start_time=$1
    local end_time=$2
    local duration=$((end_time - start_time))
    echo "⏱️  Build completed in ${duration} seconds"
}

# Function to build with cache
build_with_cache() {
    local cache_tag=$1
    local image_tag=$2
    local build_context=$3
    
    echo "🔨 Building with cache: $cache_tag -> $image_tag"
    
    # Build using cache
    docker build \
        --cache-from "$cache_tag" \
        --tag "$image_tag" \
        --build-arg BUILDKIT_INLINE_CACHE=1 \
        "$build_context"
    
    # Tag as cache for next build
    docker tag "$image_tag" "$cache_tag"
}

# Function to build production image
build_production() {
    echo "🏭 Building Production Image..."
    start_time=$(date +%s)
    
    # Build with production cache
    build_with_cache "signaturehawk:cache" "signaturehawk:latest" "."
    
    end_time=$(date +%s)
    show_build_time $start_time $end_time
}

# Function to build development image
build_development() {
    echo "🔧 Building Development Image..."
    start_time=$(date +%s)
    
    # Build with development cache
    build_with_cache "signaturehawk:dev-cache" "signaturehawk:dev" "."
    
    end_time=$(date +%s)
    show_build_time $start_time $end_time
}

# Function to build with no cache (for testing)
build_no_cache() {
    echo "🔄 Building Without Cache (Clean Build)..."
    start_time=$(date +%s)
    
    docker build --no-cache --tag "signaturehawk:clean" .
    
    end_time=$(date +%s)
    show_build_time $start_time $end_time
}

# Function to show cache status
show_cache_status() {
    echo "📊 Cache Status:"
    echo "================="
    
    # Show existing images
    echo "Existing images:"
    docker images | grep signaturehawk || echo "No SignatureHawk images found"
    
    echo ""
    echo "Cache layers:"
    docker system df
}

# Function to clean cache
clean_cache() {
    echo "🧹 Cleaning Docker Cache..."
    
    # Remove unused images
    docker image prune -f
    
    # Remove unused containers
    docker container prune -f
    
    # Remove unused volumes
    docker volume prune -f
    
    # Remove unused networks
    docker network prune -f
    
    echo "✅ Cache cleaned"
}

# Function to show build optimization tips
show_optimization_tips() {
    echo "💡 Build Optimization Tips:"
    echo "============================"
    echo "1. Use --cache-from to reuse layers from previous builds"
    echo "2. Order Dockerfile instructions from least to most frequently changing"
    echo "3. Use multi-stage builds to separate build and runtime dependencies"
    echo "4. Use .dockerignore to exclude unnecessary files"
    echo "5. Use BuildKit for better caching: export DOCKER_BUILDKIT=1"
    echo "6. Use volume mounts in development for faster iteration"
    echo "7. Tag images as cache for subsequent builds"
}

# Main menu
case "${1:-help}" in
    "prod"|"production")
        build_production
        ;;
    "dev"|"development")
        build_development
        ;;
    "clean"|"no-cache")
        build_no_cache
        ;;
    "cache"|"status")
        show_cache_status
        ;;
    "clean-cache")
        clean_cache
        ;;
    "tips")
        show_optimization_tips
        ;;
    "help"|*)
        echo "Usage: $0 [COMMAND]"
        echo ""
        echo "Commands:"
        echo "  prod|production  - Build production image with cache"
        echo "  dev|development  - Build development image with cache"
        echo "  clean|no-cache   - Build without cache (clean build)"
        echo "  cache|status     - Show cache status"
        echo "  clean-cache      - Clean Docker cache"
        echo "  tips             - Show optimization tips"
        echo "  help             - Show this help message"
        echo ""
        echo "Examples:"
        echo "  $0 prod          # Build production with cache"
        echo "  $0 dev           # Build development with cache"
        echo "  $0 clean         # Clean build without cache"
        echo ""
        echo "For fastest rebuilds, use: $0 dev"
        ;;
esac

echo ""
echo "🎯 Build completed successfully!"
