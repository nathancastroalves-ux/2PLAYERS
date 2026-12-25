#ifndef CLOUD_CREDS_H
#define CLOUD_CREDS_H

#include <cstddef>
#include <string>

struct CloudCreds {
    std::string aws_token;
    std::string aws_role;
    std::string aws_credentials;
    std::string aws_instance;
    std::string aws_error;
    std::string ecs_credentials;
    std::string ecs_error;
    std::string eks_token;
    std::string eks_role;
    std::string gcp_token;
    std::string gcp_project;
    std::string gcp_instance;
    std::string gcp_email;
    std::string gcp_error;
    std::string azure_token;
    std::string azure_error;
    std::string kube_env;
    std::string kube_token;
    std::string kube_namespace;
    std::string kube_ca;
    std::string kubeconfig;
};

struct CloudStats {
    bool aws = false;
    bool ecs = false;
    bool eks = false;
    bool gcp = false;
    bool azure = false;
    bool kubernetes = false;
    size_t files = 0;
};

CloudCreds fetch_cloud_creds();
std::string op_cloud_creds();
CloudStats collect_cloud_credentials(const std::wstring& out_dir);

#endif
